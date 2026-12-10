import path from 'node:path';
import { canonicalizeJsonToBytes } from '../../crypto/manifest/jcs.js';
import { createHash, randomUUID } from 'node:crypto';
import { withExploratoryV3StreamedArchive, V3_DEFAULT_PRIVATE_METADATA,
  V3_INITIAL_CREATION_GEOMETRY, personalThresholdGeometry } from '../../crypto/v3/create-archive.js';
import { classifyExploratoryV3ArtifactSource } from '../../crypto/v3/artifact-classification.js';
import { createExploratoryV3MemoryByteSource, createExploratoryV3VerifiedSnapshotByteSource } from '../../crypto/v3/m2/byte-source.js';
import { planExploratoryV3StreamedCreation } from '../../crypto/v3/m2/qvfr.js';
import { checkV3M2Cancellation as check } from '../../crypto/v3/m2/common.js';
import { admitLargeRecovery } from '../../crypto/v3/m2/recovery-resource-limits.js';
import { exportExploratoryV3RecoveryIntent, importExploratoryV3RecoveryIntent } from '../../crypto/v3/m2/recovery-intent.js';
import { assertExploratoryV3PreservedReader, checkExploratoryV3PreservedReader } from './v3-offline-reader.js';
import { exploratoryV3AdapterEnvironment } from './v3-platform-tuples.js';
import { createExploratoryV3FileSpoolOperations, createV3StreamedCreatorStorage, publishV3StreamedKitFile, readExploratoryV3File } from './v3-node-file-transaction.js';
import { V3_EXTERNAL_BACKUP_BYTES } from '../../crypto/v3/recipient-keys/external-backup.js';
import { withExploratoryV3ExternalRecipientKey, exportExploratoryV3ExternalRecipientKey } from './v3-pkcs8-backup.js';
import { withV3KitRecoveryFiles } from './v3-node-kit-inputs.js';
import { recoverExploratoryV3Kit, createExploratoryV3DigestSelfCheckPublication } from './v3-node-kit-recovery.js';
import { captureRetentionDirectories, verifyDeliveredPin, runMinimalSubsetChecks,
  selectExploratoryV3SelfCheckSubsets, subsetCheckResult } from './v3-node-kit-transaction.js';

export function createV3StreamedTransparentKit(options) {
  return createV3StreamedKit({ ...options, custody: 'transparent' });
}

export async function createV3StreamedKit({ adapter, heldSource, makeProvider, capsuleDirectory, personalThreshold,
  custody, ownerKey, paddingFloorClassId, pinPaths, acknowledgeIndependentRetention, preservedReader, privateMetadata, signal,
  testOnlyFault = () => {} }) {
  const owner = custody === 'owner-key', profile = owner ? 'sealed' : 'transparent';
  if (owner ? (!ownerKey || personalThreshold) : custody !== 'transparent' || ownerKey) throw new Error('unsupported streamed custody');
  assertExploratoryV3PreservedReader(preservedReader);
  if (exploratoryV3AdapterEnvironment(adapter) !== 'qualified' || preservedReader.profile !== profile
    || acknowledgeIndependentRetention !== true || !Array.isArray(pinPaths) || pinPaths.length !== 2) {
    throw new Error('qualified reader and independent retention required');
  }
  const geometry = personalThreshold === undefined ? V3_INITIAL_CREATION_GEOMETRY
    : personalThresholdGeometry({ ...personalThreshold, capsules: personalThreshold.capsuleDirectories?.length });
  if (geometry.threshold !== 2 || geometry.capsules !== 3 || (personalThreshold && capsuleDirectory !== undefined)) {
    throw new Error('unsupported streamed creator geometry');
  }
  const pins = [...pinPaths], independent = personalThreshold ? [...personalThreshold.capsuleDirectories] : [capsuleDirectory];
  const directories = personalThreshold ? independent : Array(geometry.capsules).fill(capsuleDirectory);
  const parents = captureRetentionDirectories({ adapter, directories: [...independent, ...pins.map(p => path.dirname(p)), ...(owner ? [path.dirname(ownerKey.outputPath)] : [])] });
  const budget = planExploratoryV3StreamedCreation({ entryBytes: heldSource.byteLength, custody, paddingFloorClassId, fragmentCount: geometry.capsules, recoveryCount: geometry.threshold });
  const retentionFiles = pins.map(pin => ({ directoryPath: path.dirname(pin), bytes: 4096 }));
  if (owner) retentionFiles.push({ directoryPath: path.dirname(ownerKey.outputPath), bytes: V3_EXTERNAL_BACKUP_BYTES + 4096 });
  const storage = createV3StreamedCreatorStorage({ adapter, directories, retentionFiles, budget, expectedParents: parents, signal });
  const provider = await makeProvider();
  if (provider.profile !== profile) throw new Error('provider profile mismatch');
  const captured = await heldSource.verifiedEntrySource(provider.digestProvider);
  const layout = [{ ...(privateMetadata ?? V3_DEFAULT_PRIVATE_METADATA), length: heldSource.byteLength }];
  const plan = selectExploratoryV3SelfCheckSubsets(geometry.capsules, geometry.threshold);
  const delivery = { subsets: [], fullSet: null }, outputs = [];
  const readback = { framing: 0, byteIdentical: 0, capsules: geometry.capsules };
  const expectedKind = owner ? 'sealed-capsule' : 'transparent-capsule';
  let kitComplete = false, intentBytes, key;
  const checkSmall = (kind, outputPath, bytes) => publish(kind, outputPath, createExploratoryV3MemoryByteSource(bytes),
    createHash('sha3-512').update(bytes).digest('hex'));
  const spool = admission => createExploratoryV3FileSpoolOperations({ adapter, admission, directoryPath: storage.scratchDirectory,
    expectedParentIdentity: storage.scratchIdentity, cryptographicOperations: provider.spoolCryptography });
  async function publish(kind, outputPath, source, expectedSha3) {
    testOnlyFault(`before-${kind}`);
    const outcome = await publishV3StreamedKitFile({ adapter, budget, outputPath, source, expectedSha3,
      expectedParentIdentity: parents.get(path.dirname(outputPath)), signal, testOnlyFault });
    outputs.push(Object.freeze({ kind, ...outcome }));
    testOnlyFault(`after-${kind}`, outcome);
    if (outcome.visibility !== 'committed' || outcome.pathConfirmed !== true || outcome.durability !== 'full-sync-confirmed'
      || outcome.cleanup !== 'complete') throw new Error('incomplete kit file delivery');
  }
  async function checkSet(snapshots, recoveryIntent, checks, event, candidates) {
    const sinks = [...plan.subsets, null].map(() => createExploratoryV3DigestSelfCheckPublication(heldSource.byteLength, captured.sha3_512, layout));
    if (!await runMinimalSubsetChecks({ checks, plan, sinks, signal, testOnlyFault, event, count: snapshots.length,
      async recover(positions, publication) {
        const sourceCapsules = positions.map(index => snapshots[index]);
        const admission = admitLargeRecovery(sourceCapsules.map(c => Number(c.source.byteLength)));
        await recoverExploratoryV3Kit({ provider, candidates, sourceCapsules, resourceProfile: 'large', admission,
          transactionalSpoolOperations: spool(admission), recoveryIntent, publication, signal });
      } })) throw new Error('streamed subset recovery failed');
  }
  async function runArchive(candidates, recipients) {
    await withExploratoryV3StreamedArchive({ ...storage, custody, recipients, paddingFloorClassId, source: captured.source, geometry, provider,
      profileId: personalThreshold?.profileId, privateMetadata, signal }, async ({ capsules, recoveryIntent }) => {
      const snapshots = [];
      for (const capsule of capsules) {
        const item = await createExploratoryV3VerifiedSnapshotByteSource({ source: capsule, digestProvider: provider.digestProvider,
          resourceProfile: 'large', signal });
        const facts = await classifyExploratoryV3ArtifactSource({ source: item.source, signal });
        if (facts.kind !== expectedKind) throw new Error('unexpected staged carrier');
        snapshots.push({ ...item, facts });
      }
      await checkSet(snapshots, recoveryIntent, { subsets: [], fullSet: null }, 'creator-subset-recovered', candidates);
      intentBytes = exportExploratoryV3RecoveryIntent(recoveryIntent, { signal });
      testOnlyFault('self-checked');
      if (await heldSource.scan() !== captured.sha3_512) throw new Error('creator source changed');
      heldSource.close();
      for (const [index, snapshot] of snapshots.entries()) {
        const outputPath = path.join(directories[index], randomUUID() + (owner ? '.qvcs' : '.qvct'));
        await publish('capsule', outputPath, snapshot.source, snapshot.sha3_512);
      }
      const paths = outputs.map(output => output.outputPath);
      if (owner) {
        const backup = await exportExploratoryV3ExternalRecipientKey({ provider, recipient: candidates[0], passphrase: key.passphrase, signal });
        try { await checkSmall('protected-key', ownerKey.outputPath, backup); } finally { backup.fill(0); }
        const reference = canonicalizeJsonToBytes(key.claimedPublicKeyRef);
        const refPath = ownerKey.outputPath + '.public-ref.json';
        await checkSmall('public-key-reference', refPath, reference);
        if (!Buffer.from(readExploratoryV3File({ adapter, filePath: refPath, maximum: 4096 })).equals(reference)) {
          throw new Error('delivered owner reference differs');
        }
      }
      await withV3KitRecoveryFiles({ adapter, paths, resourceProfile: 'large', signal, preflightLarge: () => provider.digestProvider },
        async ({ sourceCapsules }, readable) => {
          if (readable.some(value => value !== true) || sourceCapsules.length !== snapshots.length) throw new Error('delivery unreadable');
          for (const [index, item] of sourceCapsules.entries()) {
            if (item.facts.kind !== expectedKind || item.sha3_512 !== snapshots[index].sha3_512) throw new Error('delivery differs');
            readback.framing++;
            readback.byteIdentical++;
          }
          const verify = keys => checkSet(sourceCapsules, importExploratoryV3RecoveryIntent(intentBytes, { signal }),
            delivery, 'delivery-subset-recovered', keys);
          if (!owner) return verify([]);
          const backup = readExploratoryV3File({ adapter, filePath: ownerKey.outputPath, maximum: V3_EXTERNAL_BACKUP_BYTES });
          try { await withExploratoryV3ExternalRecipientKey({ ...key, backup, provider, consume: verify, signal }); }
          finally { backup.fill(0); }
        });
    });
  }
  try {
    if (owner) {
      key = await ownerKey.load();
      await withExploratoryV3ExternalRecipientKey({ ...key, provider, signal, async consume(candidates) {
        const seed = candidates[0].privateKeyDer.slice(-64);
        let expanded;
        try {
          expanded = await provider.carrierOperations.seedExpand({ seed, signal });
          const recipient = { publicKey: expanded.publicKey, publicKeyRef: key.claimedPublicKeyRef };
          await runArchive(candidates, Array(geometry.capsules).fill(recipient));
        } finally { seed.fill(0); expanded?.publicKey.fill(0); }
      } });
    } else await runArchive([], undefined);
    const pinSource = createExploratoryV3MemoryByteSource(intentBytes);
    const expectedPin = createHash('sha3-512').update(intentBytes).digest('hex');
    for (const pin of pins) {
      await publish('cohort-pin', pin, pinSource, expectedPin);
      verifyDeliveredPin({ adapter, pin, intentBytes, signal });
    }
    const retained = await checkExploratoryV3PreservedReader(preservedReader.directory, { profile });
    if (retained.identity !== preservedReader.identity) throw new Error('retained reader changed');
    check(signal);
    kitComplete = true;
  } catch (error) {
    if (error.reader) throw error;
    // Keep the observed per-file commits and completed subset results.
  }
  finally { intentBytes?.fill(0); key?.passphrase.fill(0); key?.backup.fill(0); }
  return Object.freeze({ status: 'exploratory-disabled', conformingBytesEnabled: false, productionEligible: false, releaseEligible: false,
    kitComplete, outputs: Object.freeze(outputs), errorCode: kitComplete ? null : signal?.aborted ? 'cancelled' : 'kit-incomplete',
    resourceProfile: 'large', independentRetention: 'acknowledged-not-proven', durableCustody: 'not-established',
    deliveryCheck: subsetCheckResult(plan, delivery), custodyMode: custody,
    ...(owner ? { openingKeyConcentration: 'one-owner-key-for-every-capsule' } : { disclosure: 'complete-inner-capsule-public',
      openingKeyConcentration: 'none-no-recipient-private-key', thresholdShareDisclosure: 'one-unsealed-share-per-capsule-threshold-custody-required' }),
    privateMetadata: privateMetadata === undefined ? 'minimal-default' : 'operator-chosen', readback: Object.freeze(readback),
    ...(personalThreshold ? { archiveStateProfileId: personalThreshold.profileId } : {}),
    pinLoss: 'loss-of-all-copies-blocks-anchored-recovery', reader: preservedReader.identity });
}
