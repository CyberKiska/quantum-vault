import { assertExploratoryV3PreservedReader, checkExploratoryV3PreservedReader } from './v3-offline-reader.js';
import { canonicalizeJsonToBytes } from '../../crypto/manifest/jcs.js';
import { decodeV3CanonicalJson } from '../../crypto/v3/format/canonical-json.js';
import { randomUUID } from 'node:crypto';
import path from 'node:path';
import { exploratoryV3PersonalGeometry, snapshotV3CreationLayout, personalThresholdGeometry, prepareExploratoryV3Archive, prepareExploratoryV3PersonalThresholdArchive, V3_INITIAL_CREATION_GEOMETRY,
  V3_INITIAL_CREATION_MAXIMUM_ENTRY_BYTES } from '../../crypto/v3/create-archive.js';
import { exportExploratoryV3RecoveryIntent, importExploratoryV3RecoveryIntent } from '../../crypto/v3/m2/recovery-intent.js';
import { compareV3TypedReferences, validateV3TypedReference } from '../../crypto/v3/digest-profile.js';
import { assertExploratoryV3BackupSecret, protectedBackupSha3_512, exportExploratoryV3ExternalRecipientKey,
  withExploratoryV3EphemeralRecipientKey, withExploratoryV3ExternalRecipientKey } from './v3-pkcs8-backup.js';
import { deriveExploratoryV3RecipientPublicKeyReference } from '../../crypto/v3/m2/qvcs.js';
import { classifyExploratoryV3Artifact } from '../../crypto/v3/artifact-classification.js';
import { V3_EXTERNAL_BACKUP_BYTES } from '../../crypto/v3/recipient-keys/external-backup.js';
import { exploratoryV3AdapterEnvironment } from './v3-platform-tuples.js';
import { fingerprintExploratoryV3PublicKeyReference } from './v3-key-fingerprint.js';
import { checkV3M2Cancellation as check, requireUnsharedBytes } from '../../crypto/v3/m2/common.js';
import { recoverExploratoryV3Kit, createExploratoryV3SelfCheckPublication, V3_KIT_CAPSULE_MAXIMUM_BYTES } from './v3-node-kit-recovery.js';
import { publishExploratoryV3File, readExploratoryV3File, captureExploratoryV3OutputDirectory } from './v3-node-file-transaction.js';

// Every custody mode defaults to 2-of-3. An explicit { threshold, capsules } takes any personal geometry; the
// erasure code needs the same threshold, so a minimal subset is `threshold` capsules.
const kitGeometry = (geometry) => (geometry === undefined ? V3_INITIAL_CREATION_GEOMETRY : exploratoryV3PersonalGeometry(geometry));
export const V3_KIT_SELF_CHECK_SUBSET_CAP = 35;

// Every subset of `size` capsule positions when there are at most the cap (3-of-7 has 35). Beyond it, a
// documented deterministic cover: `min(count, cap)` windows of `size` consecutive positions, wrapping,
// starting at floor(j*count/windows). The cover is not exhaustive and is reported as such.
export function selectExploratoryV3SelfCheckSubsets(count, size) {
  if (!Number.isInteger(count) || !Number.isInteger(size) || size < 2 || size >= count || count > 255) {
    throw new Error('invalid self-check geometry');
  }
  const choose = Math.min(size, count - size);
  let total = 1;
  for (let i = 1; i <= choose && total <= V3_KIT_SELF_CHECK_SUBSET_CAP; i += 1) total = (total * (count - choose + i)) / i;
  if (total <= V3_KIT_SELF_CHECK_SUBSET_CAP) {
    const subsets = [], pick = [];
    const walk = (from) => {
      if (pick.length === size) { subsets.push([...pick]); return; }
      for (let i = from; i <= count - (size - pick.length); i += 1) { pick.push(i); walk(i + 1); pick.pop(); }
    };
    walk(0);
    return Object.freeze({ cover: 'exhaustive', subsets: Object.freeze(subsets.map((subset) => Object.freeze(subset))) });
  }
  const windows = Math.min(count, V3_KIT_SELF_CHECK_SUBSET_CAP);
  const subsets = Array.from({ length: windows }, (_, j) => {
    const start = Math.floor((j * count) / windows);
    return Object.freeze(Array.from({ length: size }, (_unused, i) => (start + i) % count).sort((a, b) => a - b));
  });
  return Object.freeze({ cover: 'cyclic-windows', subsets: Object.freeze(subsets) });
}

// Which private entry metadata the archive carries; the values themselves are never reported.
const metadataChoice = (privateMetadata) => (privateMetadata === undefined ? 'minimal-default' : 'operator-chosen');

// Retention directories are explicit, absolute, normalized, separate, and distinct on disk.
export function captureRetentionDirectories({ adapter, directories }) {
  if (directories.some((p) => !path.isAbsolute(p) || path.normalize(p) !== p)
    || new Set(directories).size !== directories.length) throw new Error('separate explicit retention directories required');
  const parents = new Map(directories.map((directoryPath) => [directoryPath,
    captureExploratoryV3OutputDirectory({ adapter, directoryPath })]));
  if (new Set([...parents.values()].map((p) => `${p.dev}:${p.ino}`)).size !== directories.length) {
    throw new Error('retention directories must be distinct');
  }
  return parents;
}

// Per-output commitment: a later failure cannot retract an earlier file.
export function createKitPublisher({ adapter, parents, outputs, signal, testOnlyFault }) {
  return (kind, outputPath, bytes, details = {}) => {
    check(signal);
    testOnlyFault(`before-${kind}`);
    let outcome;
    try {
      outcome = publishExploratoryV3File({ adapter, outputPath, bytes, signal,
        expectedParentIdentity: parents.get(path.dirname(outputPath)) });
    } catch (error) {
      outcome = error.publication ?? { outputPath, visibility: 'not-committed',
        durability: 'not-requested', cleanup: 'not-needed', pathConfirmed: false };
    }
    outputs.push(Object.freeze({ kind, ...details, ...outcome }));
    testOnlyFault(`after-${kind}`, outcome);
    if (outcome.visibility !== 'committed' || !outcome.pathConfirmed
      || outcome.durability !== 'full-sync-confirmed' || outcome.cleanup !== 'complete') throw new Error('output incomplete');
  };
}

export function publishPins({ publish, adapter, pins, intentBytes, signal }) {
  for (const pin of pins) {
    publish('cohort-pin', pin, intentBytes);
    verifyDeliveredPin({ adapter, pin, intentBytes, signal });
  }
}

export function verifyDeliveredPin({ adapter, pin, intentBytes, signal }) {
  const readback = readExploratoryV3File({ adapter, filePath: pin, maximum: 4096 });
  importExploratoryV3RecoveryIntent(readback, { signal });
  if (readback.length !== intentBytes.length || !readback.every((byte, index) => byte === intentBytes[index])) throw new Error('pin readback mismatch');
}

// Recovers from every planned subset and then from the full set, recording each outcome in `checks` as it
// happens so a cancellation leaves the truthful partial record. `recover(positions, operations)` throws on failure.
export async function runMinimalSubsetChecks({ checks, plan, sinks, recover, signal, testOnlyFault, event, count }) {
  const attempt = async (positions, sink) => {
    check(signal);
    try { await recover(positions, sink.operations); } catch (error) {
      if (signal?.aborted) throw error;
      return false;
    }
    return sink.complete;
  };
  for (const [index, positions] of plan.subsets.entries()) {
    const recovered = await attempt(positions, sinks[index]);
    checks.subsets.push(Object.freeze({ capsules: positions, recovered }));
    if (recovered) testOnlyFault(`${event}:${positions.join('-')}`);
  }
  checks.fullSet = await attempt(Array.from({ length: count }, (_, i) => i), sinks[plan.subsets.length]);
  return checks.subsets.every((r) => r.recovered) && checks.fullSet === true;
}

export const subsetCheckResult = (plan, checks) => Object.freeze({ subsetSize: plan.subsets[0].length, cap: V3_KIT_SELF_CHECK_SUBSET_CAP,
  cover: plan.cover, planned: plan.subsets.length, subsets: Object.freeze(checks.subsets), fullSet: checks.fullSet });

// Local result only: never attach this shared inventory to recipient deliveries.
export async function createExploratoryV3ArchiveKit({ sourceBytes, revalidateSource, entryLayout, profileId, paddingFloorClassId, geometry, provider, adapter,
  recipientBackup, recipientRef, passphrase, capsuleDirectory, pinPaths, keyBackupPath,
  acknowledgeIndependentRetention, preservedReader, privateMetadata, signal, testOnlyFault = () => {} }) {
  assertExploratoryV3PreservedReader(preservedReader);
  if (provider?.profile !== 'sealed' || preservedReader.profile !== 'sealed') {
    throw new Error('sealed kit requires sealed provider and reader profiles');
  }
  if (exploratoryV3AdapterEnvironment(adapter) !== 'qualified') throw new Error('creation requires a qualified platform');
  requireUnsharedBytes(sourceBytes);
  if (entryLayout !== undefined) entryLayout = snapshotV3CreationLayout(entryLayout, sourceBytes.length);
  if (sourceBytes.length > V3_INITIAL_CREATION_MAXIMUM_ENTRY_BYTES) throw new Error('initial creation cap exceeded');
  if (acknowledgeIndependentRetention !== true || preservedReader?.checked !== true
    || !Array.isArray(pinPaths) || pinPaths.length !== 2) throw new Error('explicit key, redundant pin and offline-reader retention required');
  const pins = [...pinPaths];
  const parents = captureRetentionDirectories({ adapter,
    directories: [capsuleDirectory, ...pins.map((p) => path.dirname(p)), path.dirname(keyBackupPath)] });
  const keyRef = validateV3TypedReference(recipientRef);
  requireUnsharedBytes(recipientBackup, V3_EXTERNAL_BACKUP_BYTES);
  assertExploratoryV3BackupSecret(passphrase);
  geometry = kitGeometry(geometry);
  const source = Uint8Array.from(sourceBytes), backup = Uint8Array.from(recipientBackup), password = Uint8Array.from(passphrase);
  const plan = selectExploratoryV3SelfCheckSubsets(geometry.capsules, geometry.threshold);
  // One sink per check, built while the source is held: each keeps only its digest and length.
  const sinks = [...plan.subsets, null].map(() => createExploratoryV3SelfCheckPublication(source, entryLayout));
  const checks = { subsets: [], fullSet: null };
  const outputs = [];
  let archive, protectedExport, keyBackupSha3_512, intentBytes;
  let kitComplete = false, errorCode = null;
  try {
    await withExploratoryV3ExternalRecipientKey({ provider, backup, passphrase: password,
      claimedPublicKeyRef: keyRef, signal, consume: async (candidates) => {
        const recipient = candidates[0];
        const seed = recipient.privateKeyDer.slice(-64);
        let keys;
        try {
          keys = await provider.carrierOperations.seedExpand({ seed, signal });
          const owner = { publicKey: keys.publicKey, publicKeyRef: keyRef };
          archive = await prepareExploratoryV3Archive({ sourceBytes: source, entryLayout, profileId, paddingFloorClassId, geometry, provider, privateMetadata,
            recipients: Array.from({ length: geometry.capsules }, () => owner), signal });
        } finally { seed.fill(0); keys?.publicKey.fill(0); }
        const selfCheck = createExploratoryV3SelfCheckPublication(source, entryLayout);
        await recoverExploratoryV3Kit({ provider, candidates, capsules: archive.capsules,
          recoveryIntent: archive.recoveryIntent, publication: selfCheck.operations, signal });
        if (!selfCheck.complete) throw new Error('creator self-check failed');
        // Only the creator's completely recovered cohort may generate its pin.
        intentBytes = exportExploratoryV3RecoveryIntent(archive.recoveryIntent, { signal });
        protectedExport = await exportExploratoryV3ExternalRecipientKey({ recipient,
          passphrase: password, provider, signal });
      } });
    source.fill(0);
    testOnlyFault('self-checked');
    await revalidateSource?.();
    const publish = createKitPublisher({ adapter, parents, outputs, signal, testOnlyFault });
    for (const capsule of archive.capsules) publish('capsule', path.join(capsuleDirectory, `${randomUUID()}.qvcs`), capsule);
    keyBackupSha3_512 = protectedBackupSha3_512(protectedExport);
    publish('protected-key', keyBackupPath, protectedExport);
    const keyReadback = readExploratoryV3File({ adapter, filePath: keyBackupPath, maximum: V3_EXTERNAL_BACKUP_BYTES });
    try {
      if (protectedBackupSha3_512(keyReadback) !== keyBackupSha3_512) throw new Error('protected key readback mismatch');
      await withExploratoryV3ExternalRecipientKey({ provider, backup: keyReadback,
        passphrase: password, claimedPublicKeyRef: keyRef, signal, consume: () => true });
    } finally { keyReadback.fill(0); }
    const publicReferencePath = `${keyBackupPath}.public-ref.json`;
    publish('public-key-reference', publicReferencePath, canonicalizeJsonToBytes(keyRef));
    const { value: referenceReadback } = decodeV3CanonicalJson(readExploratoryV3File({ adapter,
      filePath: publicReferencePath, maximum: 4096 }), { maximumBytes: 4096 });
    if (!compareV3TypedReferences(referenceReadback, keyRef)) throw new Error('public reference readback mismatch');
    publishPins({ publish, adapter, pins, intentBytes, signal });
    // Every check reads the delivered files again, not the creator's in-memory copies.
    if (outputs.filter((o) => o.kind === 'capsule').length !== geometry.capsules) throw new Error('delivered capsule count differs');
    const deliveredPaths = outputs.filter((o) => o.kind === 'capsule').map((o) => o.outputPath);
    const keyReadbackForChecks = readExploratoryV3File({ adapter, filePath: keyBackupPath, maximum: V3_EXTERNAL_BACKUP_BYTES });
    try {
      if (protectedBackupSha3_512(keyReadbackForChecks) !== keyBackupSha3_512) throw new Error('protected key readback mismatch');
      await withExploratoryV3ExternalRecipientKey({ provider, backup: keyReadbackForChecks,
        passphrase: password, claimedPublicKeyRef: keyRef, signal, consume: async (candidates) => {
          const recoverySnapshot = importExploratoryV3RecoveryIntent(intentBytes);
          await runMinimalSubsetChecks({ checks, plan, sinks, signal, testOnlyFault, count: geometry.capsules, event: 'delivery-subset-recovered',
            recover: async (positions, operations) => {
              const capsules = [];
              try {
                for (const i of positions) capsules.push(readExploratoryV3File({ adapter, filePath: deliveredPaths[i], maximum: V3_KIT_CAPSULE_MAXIMUM_BYTES }));
                await recoverExploratoryV3Kit({ provider, candidates, capsules, recoveryIntent: recoverySnapshot,
                  publication: operations, signal });
              } finally { for (const bytes of capsules) bytes.fill(0); }
            } });
        } });
    } finally { keyReadbackForChecks.fill(0); }
    if (checks.subsets.some((r) => !r.recovered) || checks.fullSet !== true) throw new Error('delivery readback mismatch');
    check(signal);
    testOnlyFault('complete');
    const retainedReader = await checkExploratoryV3PreservedReader(preservedReader.directory,
      { profile: preservedReader.profile });
    if (retainedReader.identity !== preservedReader.identity) throw new Error('reader changed during transaction');
    check(signal);
    kitComplete = true;
  } catch { errorCode = signal?.aborted ? 'cancelled' : 'kit-incomplete'; }
  finally {
    source.fill(0); backup.fill(0); password.fill(0); protectedExport?.fill(0); intentBytes?.fill(0);
    for (const bytes of archive?.capsules ?? []) bytes.fill(0);
  }
  return Object.freeze({ status: 'exploratory-disabled', conformingBytesEnabled: false,
    productionEligible: false, releaseEligible: false, kitComplete, outputs: Object.freeze(outputs), errorCode,
    independentRetention: 'acknowledged-not-proven', durableCustody: 'not-established',
    deliveryCheck: subsetCheckResult(plan, checks), custodyMode: 'owner-key', privateMetadata: entryLayout ? 'operator-chosen' : metadataChoice(privateMetadata),
    ...(kitComplete ? { keyBackupSha3_512 } : {}), openingKeyConcentration: 'one-owner-key-for-every-capsule',
    pinLoss: 'loss-of-all-copies-blocks-anchored-recovery', reader: preservedReader.identity });
}

// Custodian-key mode: capsule i is sealed to custodian i's public key, so no key opens more than one capsule.
// The creator holds no opening key. Before anything is written, the same inner capsules are sealed to a
// throwaway key and fully reconstructed from every minimal subset; the delivered files are then verified by
// framing and by byte-for-byte readback, since only each custodian can open their own.
export async function createExploratoryV3CustodianKit({ sourceBytes, revalidateSource, entryLayout, profileId, paddingFloorClassId, geometry, provider, adapter, recipients, capsuleDirectories,
  pinPaths, acknowledgeIndependentRetention, preservedReader, privateMetadata, signal, testOnlyFault = () => {} }) {
  assertExploratoryV3PreservedReader(preservedReader);
  if (provider?.profile !== 'sealed' || preservedReader.profile !== 'sealed') {
    throw new Error('sealed kit requires sealed provider and reader profiles');
  }
  if (exploratoryV3AdapterEnvironment(adapter) !== 'qualified') throw new Error('creation requires a qualified platform');
  requireUnsharedBytes(sourceBytes);
  if (entryLayout !== undefined) entryLayout = snapshotV3CreationLayout(entryLayout, sourceBytes.length);
  if (sourceBytes.length > V3_INITIAL_CREATION_MAXIMUM_ENTRY_BYTES) throw new Error('initial creation cap exceeded');
  if (acknowledgeIndependentRetention !== true || preservedReader?.checked !== true
    || !Array.isArray(pinPaths) || pinPaths.length !== 2) throw new Error('explicit keys, redundant pin and offline-reader retention required');
  // One directory per custodian, in key order: each custodian's medium receives only their own capsule, and no
  // directory holds a sibling or a pin.
  geometry = kitGeometry(geometry);
  if (!Array.isArray(capsuleDirectories) || capsuleDirectories.length !== geometry.capsules) throw new Error('one capsule directory per custodian required');
  const directories = [...capsuleDirectories];
  const custodians = validateCustodianRecipients({ recipients, provider, count: geometry.capsules });
  const pins = [...pinPaths];
  const parents = captureRetentionDirectories({ adapter, directories: [...directories, ...pins.map((p) => path.dirname(p))] });
  const source = Uint8Array.from(sourceBytes);
  const plan = selectExploratoryV3SelfCheckSubsets(geometry.capsules, geometry.threshold);
  const sinks = [...plan.subsets, null].map(() => createExploratoryV3SelfCheckPublication(source, entryLayout));
  const checks = { subsets: [], fullSet: null };
  const outputs = [], readback = { framing: 0, byteIdentical: 0 };
  let archive, intentBytes;
  let kitComplete = false, errorCode = null;
  try {
    await withExploratoryV3EphemeralRecipientKey({ provider, signal, consume: async (candidates, throwaway) => {
      archive = await prepareExploratoryV3Archive({ sourceBytes: source, entryLayout, profileId, paddingFloorClassId, geometry, provider, recipients: custodians,
        selfCheckRecipient: throwaway, privateMetadata, signal });
      const recoveryIntent = archive.recoveryIntent;
      const complete = await runMinimalSubsetChecks({ checks, plan, sinks, signal, testOnlyFault, count: geometry.capsules, event: 'creator-subset-recovered',
        recover: (positions, operations) => recoverExploratoryV3Kit({ provider, candidates, recoveryIntent,
          capsules: positions.map((i) => archive.selfCheckCapsules[i]), publication: operations, signal }) });
      if (!complete) throw new Error('creator self-check failed');
      // Only a completely reconstructed cohort may generate its pin.
      intentBytes = exportExploratoryV3RecoveryIntent(recoveryIntent, { signal });
    } });
    source.fill(0);
    testOnlyFault('self-checked');
    await revalidateSource?.();
    const publish = createKitPublisher({ adapter, parents, outputs, signal, testOnlyFault });
    for (const [index, capsule] of archive.capsules.entries()) {
      const outputPath = path.join(directories[index], `${randomUUID()}.qvcs`);
      // The fingerprint is what the operator compares with each custodian to catch a substituted public key.
      publish('capsule', outputPath, capsule, { custodianKeyRef: custodians[index].publicKeyRef.digestValue,
        custodianKeyFingerprint: fingerprintExploratoryV3PublicKeyReference(custodians[index].publicKeyRef) });
      const bytes = readExploratoryV3File({ adapter, filePath: outputPath, maximum: V3_KIT_CAPSULE_MAXIMUM_BYTES });
      try {
        const framed = classifyExploratoryV3Artifact({ bytes, signal }).kind === 'sealed-capsule';
        const identical = bytes.length === capsule.length && bytes.every((b, i) => b === capsule[i]);
        readback.framing += framed ? 1 : 0; readback.byteIdentical += identical ? 1 : 0;
        if (!framed || !identical) throw new Error('capsule readback mismatch');
      } finally { bytes.fill(0); }
    }
    publishPins({ publish, adapter, pins, intentBytes, signal });
    check(signal);
    testOnlyFault('complete');
    const retainedReader = await checkExploratoryV3PreservedReader(preservedReader.directory,
      { profile: preservedReader.profile });
    if (retainedReader.identity !== preservedReader.identity) throw new Error('reader changed during transaction');
    check(signal);
    kitComplete = true;
  } catch { errorCode = signal?.aborted ? 'cancelled' : 'kit-incomplete'; }
  finally {
    source.fill(0); intentBytes?.fill(0);
    for (const bytes of [...(archive?.capsules ?? []), ...(archive?.selfCheckCapsules ?? [])]) bytes.fill(0);
    for (const custodian of custodians) custodian.publicKey.fill(0);
  }
  return Object.freeze({ status: 'exploratory-disabled', conformingBytesEnabled: false,
    productionEligible: false, releaseEligible: false, kitDelivered: kitComplete, kitComplete: false,
    custodianConfirmation: kitComplete ? 'pending' : 'not-applicable', outputs: Object.freeze(outputs), errorCode,
    independentRetention: 'acknowledged-not-proven', durableCustody: 'not-established',
    custodyMode: 'custodian-keys', openingKeyConcentration: 'one-distinct-key-per-capsule', creatorHoldsOpeningKey: false,
    privateMetadata: entryLayout ? 'operator-chosen' : metadataChoice(privateMetadata),
    reconstructionCheck: Object.freeze({ basis: 'throwaway-key-copies-of-the-same-inner-capsules', ...subsetCheckResult(plan, checks) }),
    readback: Object.freeze({ ...readback, capsules: geometry.capsules }),
    pinLoss: 'loss-of-all-copies-blocks-anchored-recovery', reader: preservedReader.identity });
}

// One validated key per capsule: each public key must be canonical and equal its own reference, and no key repeats.
export function validateCustodianRecipients({ recipients, provider, count }) {
  if (!Array.isArray(recipients) || recipients.length !== count) throw new Error('one custodian key per capsule required');
  const seen = new Set(), custodians = [];
  try {
    for (const recipient of recipients) {
      const publicKey = Uint8Array.from(requireUnsharedBytes(recipient?.publicKey, 1_568));
      custodians.push({ publicKey, publicKeyRef: undefined });
      const derived = deriveExploratoryV3RecipientPublicKeyReference({ publicKey, digestProvider: provider.digestProvider });
      const claimed = validateV3TypedReference(recipient.publicKeyRef);
      if (claimed.objectType !== 'public-key' || !compareV3TypedReferences(derived, claimed)) throw new Error('custodian key reference mismatch');
      if (seen.has(derived.digestValue)) throw new Error('repeated custodian key');
      seen.add(derived.digestValue);
      custodians.at(-1).publicKeyRef = derived;
    }
  } catch (error) {
    for (const custodian of custodians) custodian.publicKey.fill(0);
    throw error;
  }
  return custodians;
}

// Transparent mode has no recipient opening key. Confidentiality rests on custody of the capsule files:
// any two of the initial three recover the archive. The
// capsules are public QVCT carriers by deliberate profile choice. No recipient opening key is needed; the
// archive still has a random DEK and recovery secret. The creator can check what it
// delivers directly: a full recovery in memory first, then every delivered pair and the full set from the files.
export async function createExploratoryV3TransparentKit({ sourceBytes, revalidateSource, entryLayout, profileId, provider, adapter, capsuleDirectory, personalThreshold, pinPaths,
  acknowledgeIndependentRetention, preservedReader, privateMetadata, signal, testOnlyFault = () => {} }) {
  assertExploratoryV3PreservedReader(preservedReader);
  if (provider?.profile !== 'transparent' || preservedReader.profile !== 'transparent') {
    throw new Error('transparent kit requires transparent provider and reader profiles');
  }
  if (exploratoryV3AdapterEnvironment(adapter) !== 'qualified') throw new Error('creation requires a qualified platform');
  requireUnsharedBytes(sourceBytes);
  if (entryLayout !== undefined) entryLayout = snapshotV3CreationLayout(entryLayout, sourceBytes.length);
  if (sourceBytes.length > V3_INITIAL_CREATION_MAXIMUM_ENTRY_BYTES) throw new Error('initial creation cap exceeded');
  if (acknowledgeIndependentRetention !== true || preservedReader?.checked !== true
    || !Array.isArray(pinPaths) || pinPaths.length !== 2) throw new Error('explicit redundant pin and offline-reader retention required');
  const geometry = personalThreshold === undefined ? V3_INITIAL_CREATION_GEOMETRY
    : personalThresholdGeometry({ ...personalThreshold, capsules: personalThreshold.capsuleDirectories?.length });
  if (personalThreshold !== undefined && (capsuleDirectory !== undefined || !Array.isArray(personalThreshold.capsuleDirectories))) {
    throw new Error('one distinct output directory per transparent threshold share required');
  }
  const directories = personalThreshold === undefined ? [capsuleDirectory] : [...personalThreshold.capsuleDirectories];
  const pins = [...pinPaths];
  const parents = captureRetentionDirectories({ adapter, directories: [...directories, ...pins.map((p) => path.dirname(p))] });
  const source = Uint8Array.from(sourceBytes);
  const plan = selectExploratoryV3SelfCheckSubsets(geometry.capsules, geometry.threshold);
  const sinks = [...plan.subsets, null].map(() => createExploratoryV3SelfCheckPublication(source, entryLayout));
  const selfCheck = createExploratoryV3SelfCheckPublication(source, entryLayout);
  const checks = { subsets: [], fullSet: null };
  const outputs = [], readback = { framing: 0, byteIdentical: 0 };
  let archive, intentBytes;
  let kitComplete = false, errorCode = null;
  try {
    const input = { sourceBytes: source, entryLayout, profileId, provider, privateMetadata, signal };
    archive = personalThreshold === undefined
      ? await prepareExploratoryV3Archive({ ...input, disclosure: 'transparent' })
      : await prepareExploratoryV3PersonalThresholdArchive({ ...input, ...geometry, profileId: personalThreshold.profileId });
    const { recoveryIntent } = archive;
    if (personalThreshold !== undefined) {
      for (const positions of plan.subsets) {
        const sink = createExploratoryV3SelfCheckPublication(source, entryLayout);
        await recoverExploratoryV3Kit({ provider, candidates: [], capsules: positions.map((i) => archive.capsules[i]),
          recoveryIntent, publication: sink.operations, signal });
        if (!sink.complete) throw new Error('creator subset check failed');
      }
    }
    await recoverExploratoryV3Kit({ provider, candidates: [], capsules: archive.capsules, recoveryIntent,
      publication: selfCheck.operations, signal });
    if (!selfCheck.complete) throw new Error('creator self-check failed');
    intentBytes = exportExploratoryV3RecoveryIntent(recoveryIntent, { signal });
    source.fill(0);
    testOnlyFault('self-checked');
    await revalidateSource?.();
    const publish = createKitPublisher({ adapter, parents, outputs, signal, testOnlyFault });
    for (const [index, capsule] of archive.capsules.entries()) {
      const outputPath = path.join(personalThreshold === undefined ? capsuleDirectory : directories[index], `${randomUUID()}.qvct`);
      publish('capsule', outputPath, capsule);
      const bytes = readExploratoryV3File({ adapter, filePath: outputPath, maximum: V3_KIT_CAPSULE_MAXIMUM_BYTES });
      try {
        const framed = classifyExploratoryV3Artifact({ bytes, signal }).kind === 'transparent-capsule';
        const identical = bytes.length === capsule.length && bytes.every((b, i) => b === capsule[i]);
        readback.framing += framed ? 1 : 0; readback.byteIdentical += identical ? 1 : 0;
        if (!framed || !identical) throw new Error('capsule readback mismatch');
      } finally { bytes.fill(0); }
    }
    publishPins({ publish, adapter, pins, intentBytes, signal });
    // Every check reads the delivered files again, not the creator's in-memory copies.
    const deliveredPaths = outputs.filter((o) => o.kind === 'capsule').map((o) => o.outputPath);
    const recoverySnapshot = importExploratoryV3RecoveryIntent(intentBytes);
    await runMinimalSubsetChecks({ checks, plan, sinks, signal, testOnlyFault, count: geometry.capsules, event: 'delivery-subset-recovered',
      recover: async (positions, operations) => {
        const capsules = [];
        try {
          for (const i of positions) capsules.push(readExploratoryV3File({ adapter, filePath: deliveredPaths[i], maximum: V3_KIT_CAPSULE_MAXIMUM_BYTES }));
          await recoverExploratoryV3Kit({ provider, candidates: [], capsules, recoveryIntent: recoverySnapshot,
            publication: operations, signal });
        } finally { for (const bytes of capsules) bytes.fill(0); }
      } });
    if (checks.subsets.some((r) => !r.recovered) || checks.fullSet !== true) throw new Error('delivery readback mismatch');
    check(signal);
    testOnlyFault('complete');
    const retainedReader = await checkExploratoryV3PreservedReader(preservedReader.directory,
      { profile: preservedReader.profile });
    if (retainedReader.identity !== preservedReader.identity) throw new Error('reader changed during transaction');
    check(signal);
    kitComplete = true;
  } catch { errorCode = signal?.aborted ? 'cancelled' : 'kit-incomplete'; }
  finally {
    source.fill(0); intentBytes?.fill(0);
    for (const bytes of archive?.capsules ?? []) bytes.fill(0);
  }
  return Object.freeze({ status: 'exploratory-disabled', conformingBytesEnabled: false,
    productionEligible: false, releaseEligible: false, kitComplete, outputs: Object.freeze(outputs), errorCode,
    independentRetention: 'acknowledged-not-proven', durableCustody: 'not-established',
    deliveryCheck: subsetCheckResult(plan, checks), custodyMode: 'transparent', disclosure: 'complete-inner-capsule-public',
    openingKeyConcentration: 'none-no-recipient-private-key',
    thresholdShareDisclosure: 'one-unsealed-share-per-capsule-threshold-custody-required',
    privateMetadata: entryLayout ? 'operator-chosen' : metadataChoice(privateMetadata),
    readback: Object.freeze({ ...readback, capsules: geometry.capsules }),
    ...(personalThreshold === undefined ? {} : { archiveStateProfileId: personalThreshold.profileId }),
    pinLoss: 'loss-of-all-copies-blocks-anchored-recovery', reader: preservedReader.identity });
}
