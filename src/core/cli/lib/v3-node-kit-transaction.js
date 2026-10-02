import { assertExploratoryV3PreservedReader, checkExploratoryV3PreservedReader } from './v3-offline-reader.js';
import { canonicalizeJsonToBytes } from '../../crypto/manifest/jcs.js';
import { decodeV3CanonicalJson } from '../../crypto/v3/format/canonical-json.js';
import { randomUUID } from 'node:crypto';
import path from 'node:path';
import { prepareExploratoryV3Archive, V3_INITIAL_CREATION_MAXIMUM_ENTRY_BYTES } from '../../crypto/v3/create-archive.js';
import { exportExploratoryV3RecoveryIntent, importExploratoryV3RecoveryIntent } from '../../crypto/v3/m2/recovery-intent.js';
import { compareV3TypedReferences, validateV3TypedReference } from '../../crypto/v3/digest-profile.js';
import { assertExploratoryV3BackupSecret, exportExploratoryV3ExternalRecipientKey,
  withExploratoryV3ExternalRecipientKey } from './v3-pkcs8-backup.js';
import { V3_EXTERNAL_BACKUP_BYTES } from '../../crypto/v3/recipient-keys/external-backup.js';
import { exploratoryV3AdapterEnvironment } from './v3-platform-tuples.js';
import { checkV3M2Cancellation as check, requireUnsharedBytes } from '../../crypto/v3/m2/common.js';
import { recoverExploratoryV3Kit, createExploratoryV3SelfCheckPublication } from './v3-node-kit-recovery.js';
import { publishExploratoryV3File, readExploratoryV3File, captureExploratoryV3OutputDirectory } from './v3-node-file-transaction.js';

// ponytail: creation emits one fixed 2-of-3 geometry (create-archive.js); another needs its own qualification.
const KIT_CAPSULES = 3;
const KIT_MINIMAL_SUBSET = 2;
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

// Local result only: never attach this shared inventory to recipient deliveries.
export async function createExploratoryV3ArchiveKit({ sourceBytes, provider, backupPlan, adapter,
  recipientBackup, recipientRef, passphrase, capsuleDirectory, pinPaths, keyBackupPath,
  acknowledgeIndependentRetention, preservedReader, signal, testOnlyFault = () => {} }) {
  assertExploratoryV3PreservedReader(preservedReader);
  if (exploratoryV3AdapterEnvironment(adapter) !== 'qualified') throw new Error('creation requires a qualified platform');
  requireUnsharedBytes(sourceBytes);
  if (sourceBytes.length > V3_INITIAL_CREATION_MAXIMUM_ENTRY_BYTES) throw new Error('initial creation cap exceeded');
  if (acknowledgeIndependentRetention !== true || preservedReader?.checked !== true
    || !Array.isArray(pinPaths) || pinPaths.length !== 2) throw new Error('explicit key, redundant pin and offline-reader retention required');
  const pins = [...pinPaths];
  const directories = [capsuleDirectory, ...pins.map((p) => path.dirname(p)), path.dirname(keyBackupPath)];
  if (directories.some((p) => !path.isAbsolute(p) || path.normalize(p) !== p)
    || new Set(directories).size !== directories.length) throw new Error('separate explicit retention directories required');
  const parents = new Map(directories.map((directoryPath) => [directoryPath,
    captureExploratoryV3OutputDirectory({ adapter, directoryPath })]));
  if (new Set([...parents.values()].map((p) => `${p.dev}:${p.ino}`)).size !== directories.length) {
    throw new Error('retention directories must be distinct');
  }
  const keyRef = validateV3TypedReference(recipientRef);
  requireUnsharedBytes(recipientBackup, V3_EXTERNAL_BACKUP_BYTES);
  assertExploratoryV3BackupSecret(passphrase);
  const source = Uint8Array.from(sourceBytes), backup = Uint8Array.from(recipientBackup), password = Uint8Array.from(passphrase);
  const plan = selectExploratoryV3SelfCheckSubsets(KIT_CAPSULES, KIT_MINIMAL_SUBSET);
  // One sink per check, built while the source is held: each keeps only its digest and length.
  const sinks = [...plan.subsets, null].map(() => createExploratoryV3SelfCheckPublication(source));
  const subsetResults = [];
  let fullSet = null;
  const outputs = [];
  let archive, protectedExport, intentBytes;
  let kitComplete = false, errorCode = null;
  try {
    await withExploratoryV3ExternalRecipientKey({ plan: backupPlan, provider, backup, passphrase: password,
      claimedPublicKeyRef: keyRef, signal, consume: async (candidates) => {
        const recipient = candidates[0];
        const seed = recipient.privateKeyDer.slice(-64);
        let keys;
        try {
          keys = await provider.carrierOperations.seedExpand({ seed, signal });
          archive = await prepareExploratoryV3Archive({ sourceBytes: source, provider,
            recipientPublicKey: keys.publicKey, recipientPublicKeyRef: keyRef, signal });
        } finally { seed.fill(0); keys?.privateKey.fill(0); keys?.publicKey.fill(0); }
        const selfCheck = createExploratoryV3SelfCheckPublication(source);
        await recoverExploratoryV3Kit({ provider, candidates, capsules: archive.capsules,
          recoveryIntent: { expectedCohortRef: archive.expectedCohortRef }, publication: selfCheck.operations, signal });
        if (!selfCheck.complete) throw new Error('creator self-check failed');
        // Only the creator's completely recovered cohort may generate its pin.
        intentBytes = exportExploratoryV3RecoveryIntent({ expectedCohortRef: archive.expectedCohortRef }, { signal });
        protectedExport = await exportExploratoryV3ExternalRecipientKey({ plan: backupPlan, recipient,
          passphrase: password, provider, signal });
      } });
    source.fill(0);
    testOnlyFault('self-checked');
    const publish = (kind, outputPath, bytes) => {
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
      outputs.push(Object.freeze({ kind, ...outcome }));
      testOnlyFault(`after-${kind}`, outcome);
      if (outcome.visibility !== 'committed' || !outcome.pathConfirmed
        || outcome.durability !== 'fsync-confirmed' || outcome.cleanup !== 'complete') throw new Error('output incomplete');
    };
    // Per-output commitment: subsequent failure cannot retract an earlier file.
    for (const capsule of archive.capsules) publish('capsule', path.join(capsuleDirectory, `${randomUUID()}.qvcs`), capsule);
    publish('protected-key', keyBackupPath, protectedExport);
    const keyReadback = readExploratoryV3File({ adapter, filePath: keyBackupPath, maximum: V3_EXTERNAL_BACKUP_BYTES });
    try {
      await withExploratoryV3ExternalRecipientKey({ plan: backupPlan, provider, backup: keyReadback,
        passphrase: password, claimedPublicKeyRef: keyRef, signal, consume: () => true });
    } finally { keyReadback.fill(0); }
    const publicReferencePath = `${keyBackupPath}.public-ref.json`;
    publish('public-key-reference', publicReferencePath, canonicalizeJsonToBytes(keyRef));
    const { value: referenceReadback } = decodeV3CanonicalJson(readExploratoryV3File({ adapter,
      filePath: publicReferencePath, maximum: 4096 }), { maximumBytes: 4096 });
    if (!compareV3TypedReferences(referenceReadback, keyRef)) throw new Error('public reference readback mismatch');
    for (const pin of pins) {
      publish('cohort-pin', pin, intentBytes);
      const readback = importExploratoryV3RecoveryIntent(readExploratoryV3File({ adapter, filePath: pin, maximum: 4096 }), { signal });
      if (!compareV3TypedReferences(readback.expectedCohortRef, archive.expectedCohortRef)) throw new Error('pin readback mismatch');
    }
    // Every check reads the delivered files again, not the creator's in-memory copies.
    if (outputs.filter((o) => o.kind === 'capsule').length !== KIT_CAPSULES) throw new Error('delivered capsule count differs');
    const deliveredPaths = outputs.filter((o) => o.kind === 'capsule').map((o) => o.outputPath);
    const keyReadbackForChecks = readExploratoryV3File({ adapter, filePath: keyBackupPath, maximum: V3_EXTERNAL_BACKUP_BYTES });
    try {
      await withExploratoryV3ExternalRecipientKey({ plan: backupPlan, provider, backup: keyReadbackForChecks,
        passphrase: password, claimedPublicKeyRef: keyRef, signal, consume: async (candidates) => {
          const recoverFrom = async (positions, sink) => {
            check(signal);
            const delivered = [];
            try {
              for (const i of positions) delivered.push(readExploratoryV3File({ adapter, filePath: deliveredPaths[i], maximum: 262_500 }));
              await recoverExploratoryV3Kit({ provider, candidates, capsules: delivered,
                recoveryIntent: importExploratoryV3RecoveryIntent(intentBytes), publication: sink.operations, signal });
            } catch (error) {
              if (signal?.aborted) throw error;
              return false;
            } finally { for (const bytes of delivered) bytes.fill(0); }
            return sink.complete;
          };
          for (const [index, positions] of plan.subsets.entries()) {
            const recovered = await recoverFrom(positions, sinks[index]);
            subsetResults.push(Object.freeze({ capsules: positions, recovered }));
            if (recovered) testOnlyFault(`delivery-subset-recovered:${positions.join('-')}`);
          }
          fullSet = await recoverFrom(deliveredPaths.map((_, i) => i), sinks[plan.subsets.length]);
        } });
    } finally { keyReadbackForChecks.fill(0); }
    if (subsetResults.some((r) => !r.recovered) || fullSet !== true) throw new Error('delivery readback mismatch');
    check(signal);
    testOnlyFault('complete');
    const retainedReader = await checkExploratoryV3PreservedReader(preservedReader.directory);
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
    deliveryCheck: Object.freeze({ subsetSize: KIT_MINIMAL_SUBSET, cap: V3_KIT_SELF_CHECK_SUBSET_CAP, cover: plan.cover,
      planned: plan.subsets.length, subsets: Object.freeze(subsetResults), fullSet }),
    openingKeyConcentration: 'one-owner-key-for-all-three-capsules',
    pinLoss: 'loss-of-all-copies-blocks-anchored-recovery', reader: preservedReader.identity });
}
