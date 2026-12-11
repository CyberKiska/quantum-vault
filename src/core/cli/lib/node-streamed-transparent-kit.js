import path from 'node:path';
import { canonicalizeJsonToBytes } from '../../crypto/manifest/jcs.js';
import { createHash, randomUUID } from 'node:crypto';
import { withStreamedArchive, DEFAULT_PRIVATE_METADATA,
  INITIAL_CREATION_GEOMETRY, personalGeometry, personalThresholdGeometry } from '../../crypto/create-archive.js';
import { classifyArtifactSource } from '../../crypto/artifact-classification.js';
import { createMemoryByteSource, createVerifiedSnapshotByteSource } from '../../crypto/byte-source.js';
import { planStreamedCreation } from '../../crypto/qvfr.js';
import { checkCancellation as check } from '../../crypto/common.js';
import { admitLargeRecovery } from '../../crypto/recovery-resource-limits.js';
import { exportRecoveryIntent, importRecoveryIntent } from '../../crypto/recovery-intent.js';
import { assertPreservedReader, checkPreservedReader } from './offline-reader.js';
import { adapterEnvironment } from './platform-tuples.js';
import { createFileSpoolOperations, createStreamedCreatorStorage, publishStreamedKitFile, readLocalFile } from './node-file-transaction.js';
import { EXTERNAL_BACKUP_BYTES } from '../../crypto/recipient-keys/external-backup.js';
import { withEphemeralRecipientKey, withExternalRecipientKey, exportExternalRecipientKey } from './pkcs8-backup.js';
import { publicResourceLimit, withKitRecoveryFiles } from './node-kit-inputs.js';
import { recoverKit, createDigestSelfCheckPublication } from './node-kit-recovery.js';
import { fingerprintPublicKeyReference } from './key-fingerprint.js';
import { captureRetentionDirectories, verifyDeliveredPin, runMinimalSubsetChecks, validateCustodianRecipients,
  selectSelfCheckSubsets, subsetCheckResult } from './node-kit-transaction.js';

export function createStreamedTransparentKit(options) {
  return createStreamedKit({ ...options, custody: 'transparent' });
}

export async function createStreamedKit({ adapter, heldSource, makeProvider, capsuleDirectory, personalThreshold, geometry: requestedGeometry,
  custody, ownerKey, custodianKeys, paddingFloorClassId, pinPaths, acknowledgeIndependentRetention, preservedReader, privateMetadata, signal,
  testOnlyFault = () => {} }) {
  const owner = custody === 'owner-key', distinct = custody === 'distinct-custodian', transparent = custody === 'transparent';
  const profile = transparent ? 'transparent' : 'sealed';
  if (!(owner || distinct || transparent) || owner !== Boolean(ownerKey) || distinct !== Boolean(custodianKeys)
    || (personalThreshold && (!transparent || requestedGeometry || capsuleDirectory !== undefined)) || (distinct && capsuleDirectory !== undefined)) {
    throw new Error('unsupported streamed custody');
  }
  assertPreservedReader(preservedReader);
  if (adapterEnvironment(adapter) !== 'qualified' || preservedReader.profile !== profile
    || acknowledgeIndependentRetention !== true || !Array.isArray(pinPaths) || pinPaths.length !== 2) {
    throw new Error('qualified reader and independent retention required');
  }
  const geometry = personalGeometry(personalThreshold === undefined ? (requestedGeometry ?? INITIAL_CREATION_GEOMETRY)
    : personalThresholdGeometry({ ...personalThreshold, capsules: personalThreshold.capsuleDirectories?.length }));
  if (distinct && custodianKeys.directories?.length !== geometry.capsules) throw new Error('one delivery directory per custodian required');
  const pins = [...pinPaths], perRecipient = personalThreshold?.capsuleDirectories ?? custodianKeys?.directories;
  const independent = perRecipient ? [...perRecipient] : [capsuleDirectory];
  const directories = perRecipient ? independent : Array(geometry.capsules).fill(capsuleDirectory);
  const parents = captureRetentionDirectories({ adapter, directories: [...independent, ...pins.map(p => path.dirname(p)), ...(owner ? [path.dirname(ownerKey.outputPath)] : [])] });
  let budget, storage;
  try {
    budget = planStreamedCreation({ entryBytes: heldSource.byteLength, custody, paddingFloorClassId, fragmentCount: geometry.capsules, recoveryCount: geometry.threshold });
    const retentionFiles = pins.map(pin => ({ directoryPath: path.dirname(pin), bytes: 4096 }));
    if (owner) retentionFiles.push({ directoryPath: path.dirname(ownerKey.outputPath), bytes: EXTERNAL_BACKUP_BYTES + 4096 });
    storage = createStreamedCreatorStorage({ adapter, directories, retentionFiles, budget, expectedParents: parents, signal });
  } catch (error) { throw publicResourceLimit(error); }
  const provider = await makeProvider();
  if (provider.profile !== profile) throw new Error('provider profile mismatch');
  const captured = await heldSource.verifiedEntrySource(provider.digestProvider);
  const layout = [{ ...(privateMetadata ?? DEFAULT_PRIVATE_METADATA), length: heldSource.byteLength }];
  const plan = selectSelfCheckSubsets(geometry.capsules, geometry.threshold);
  const prepublication = { subsets: [], fullSet: null }, delivery = { subsets: [], fullSet: null }, outputs = [];
  const readback = { framing: 0, byteIdentical: 0, capsules: geometry.capsules };
  const expectedKind = transparent ? 'transparent-capsule' : 'sealed-capsule';
  let kitComplete = false, intentBytes, key, custodians, protectedBackupDigest;
  const checkSmall = (kind, outputPath, bytes) => publish(kind, outputPath, createMemoryByteSource(bytes),
    createHash('sha3-512').update(bytes).digest('hex'));
  const spool = admission => createFileSpoolOperations({ adapter, admission, directoryPath: storage.scratchDirectory,
    expectedParentIdentity: storage.scratchIdentity, cryptographicOperations: provider.spoolCryptography });
  async function publish(kind, outputPath, source, expectedSha3, details) {
    testOnlyFault(`before-${kind}`);
    const outcome = await publishStreamedKitFile({ adapter, budget, outputPath, source, expectedSha3,
      expectedParentIdentity: parents.get(path.dirname(outputPath)), signal, testOnlyFault });
    outputs.push(Object.freeze({ kind, ...details, ...outcome }));
    testOnlyFault(`after-${kind}`, outcome);
    if (outcome.visibility !== 'committed' || outcome.pathConfirmed !== true || outcome.durability !== 'full-sync-confirmed'
      || outcome.cleanup !== 'complete') throw new Error('incomplete kit file delivery');
  }
  async function checkSet(snapshots, recoveryIntent, checks, event, candidates) {
    const sinks = [...plan.subsets, null].map(() => createDigestSelfCheckPublication(heldSource.byteLength, captured.sha3_512, layout));
    if (!await runMinimalSubsetChecks({ checks, plan, sinks, signal, testOnlyFault, event, count: snapshots.length,
      async recover(positions, publication) {
        const sourceCapsules = positions.map(index => snapshots[index]);
        const admission = admitLargeRecovery(sourceCapsules.map(c => Number(c.source.byteLength)));
        await recoverKit({ provider, candidates, sourceCapsules, resourceProfile: 'large', admission,
          transactionalSpoolOperations: spool(admission), recoveryIntent, publication, signal });
      } })) throw new Error('streamed subset recovery failed');
  }
  async function snapshotCapsules(capsules) {
    const snapshots = [];
    for (const capsule of capsules) {
      const item = await createVerifiedSnapshotByteSource({ source: capsule, digestProvider: provider.digestProvider,
        resourceProfile: 'large', signal });
      const facts = await classifyArtifactSource({ source: item.source, signal });
      if (facts.kind !== expectedKind) throw new Error('unexpected staged carrier');
      snapshots.push({ ...item, facts });
    }
    return snapshots;
  }
  async function runArchive(candidates, recipients, selfCheckRecipient) {
    const publishedDigests = await withStreamedArchive({ ...storage, custody, recipients, selfCheckRecipient, paddingFloorClassId,
      source: captured.source, geometry, provider, profileId: personalThreshold?.profileId, privateMetadata, signal },
    async ({ capsules, selfCheckCapsules, recoveryIntent }) => {
      const snapshots = await snapshotCapsules(capsules);
      const checking = distinct ? await snapshotCapsules(selfCheckCapsules) : snapshots;
      await checkSet(checking, recoveryIntent, prepublication, 'creator-subset-recovered', candidates);
      intentBytes = exportRecoveryIntent(recoveryIntent, { signal });
      testOnlyFault('self-checked');
      if (await heldSource.scan() !== captured.sha3_512) throw new Error('creator source changed');
      heldSource.close();
      for (const [index, snapshot] of snapshots.entries()) {
        const outputPath = path.join(directories[index], randomUUID() + (transparent ? '.qvct' : '.qvcs'));
        const ref = custodians?.[index].publicKeyRef;
        const details = ref ? { custodianKeyRef: ref.digestValue, custodianKeyFingerprint: fingerprintPublicKeyReference(ref) } : undefined;
        await publish('capsule', outputPath, snapshot.source, snapshot.sha3_512, details);
      }
      if (owner) {
        const backup = await exportExternalRecipientKey({ provider, recipient: candidates[0], passphrase: key.passphrase, signal });
        try {
          protectedBackupDigest = createHash('sha3-512').update(backup).digest('hex');
          await publish('protected-key', ownerKey.outputPath, createMemoryByteSource(backup), protectedBackupDigest);
        } finally { backup.fill(0); }
        const reference = canonicalizeJsonToBytes(key.claimedPublicKeyRef);
        const refPath = ownerKey.outputPath + '.public-ref.json';
        await checkSmall('public-key-reference', refPath, reference);
        if (!Buffer.from(readLocalFile({ adapter, filePath: refPath, maximum: 4096 })).equals(reference)) {
          throw new Error('delivered owner reference differs');
        }
      }
      return snapshots.map(snapshot => snapshot.sha3_512);
    });
    // All staged carriers and writer stores have been closed at this point.
    const paths = outputs.filter(output => output.kind === 'capsule').map(output => output.outputPath);
    await withKitRecoveryFiles({ adapter, paths, resourceProfile: 'large', signal, preflightLarge: () => provider.digestProvider },
      async ({ sourceCapsules }, readable) => {
        if (readable.some(value => value !== true) || sourceCapsules.length !== publishedDigests.length) throw new Error('delivery unreadable');
        for (const [index, item] of sourceCapsules.entries()) {
          if (item.facts.kind !== expectedKind || item.sha3_512 !== publishedDigests[index]) throw new Error('delivery differs');
          readback.framing++;
          readback.byteIdentical++;
        }
        // A distinct custodian holds the only opening key for the delivered capsule.
        if (distinct) return;
        const verify = keys => checkSet(sourceCapsules, importRecoveryIntent(intentBytes, { signal }),
          delivery, 'delivery-subset-recovered', keys);
        if (!owner) return verify([]);
        const backup = readLocalFile({ adapter, filePath: ownerKey.outputPath, maximum: EXTERNAL_BACKUP_BYTES });
        try {
          if (createHash('sha3-512').update(backup).digest('hex') !== protectedBackupDigest) throw new Error('delivered owner backup differs');
          await withExternalRecipientKey({ ...key, backup, provider, consume: verify, signal });
        }
        finally { backup.fill(0); }
      });
  }
  try {
    if (owner) {
      key = await ownerKey.load();
      await withExternalRecipientKey({ ...key, provider, signal, async consume(candidates) {
        const seed = candidates[0].privateKeyDer.slice(-64);
        let expanded;
        try {
          expanded = await provider.carrierOperations.seedExpand({ seed, signal });
          const recipient = { publicKey: expanded.publicKey, publicKeyRef: key.claimedPublicKeyRef };
          await runArchive(candidates, Array(geometry.capsules).fill(recipient));
        } finally { seed.fill(0); expanded?.publicKey.fill(0); }
      } });
    } else if (distinct) {
      custodians = validateCustodianRecipients({ recipients: await custodianKeys.load(provider), provider, count: geometry.capsules });
      await withEphemeralRecipientKey({ provider, signal,
        consume: (candidates, throwaway) => runArchive(candidates, custodians, throwaway) });
    } else await runArchive([], undefined);
    const pinSource = createMemoryByteSource(intentBytes);
    const expectedPin = createHash('sha3-512').update(intentBytes).digest('hex');
    for (const pin of pins) {
      await publish('cohort-pin', pin, pinSource, expectedPin);
      verifyDeliveredPin({ adapter, pin, intentBytes, signal });
    }
    const retained = await checkPreservedReader(preservedReader.directory, { profile });
    if (retained.identity !== preservedReader.identity) throw new Error('retained reader changed');
    check(signal);
    kitComplete = true;
  } catch (error) {
    if (error.reader) throw error;
    // Keep the observed per-file commits and completed subset results.
  }
  finally {
    intentBytes?.fill(0); key?.passphrase.fill(0); key?.backup.fill(0);
    for (const item of custodians ?? []) item.publicKey.fill(0);
  }
  return Object.freeze({ kitComplete: kitComplete && !distinct, outputs: Object.freeze(outputs), errorCode: kitComplete ? null : signal?.aborted ? 'cancelled' : 'kit-incomplete',
    resourceProfile: 'large', independentRetention: 'acknowledged-not-proven', durableCustody: 'not-established',
    ...(distinct ? { kitDelivered: kitComplete, custodianConfirmation: kitComplete ? 'pending' : 'not-applicable',
      custodyMode: 'custodian-keys', openingKeyConcentration: 'one-distinct-key-per-capsule', creatorHoldsOpeningKey: false,
      reconstructionCheck: { basis: 'throwaway-key-copies-of-the-same-inner-capsules', ...subsetCheckResult(plan, prepublication) } }
      : { deliveryCheck: subsetCheckResult(plan, delivery), custodyMode: custody }),
    ...(owner ? { openingKeyConcentration: 'one-owner-key-for-every-capsule' } : {}),
    ...(owner && kitComplete ? { keyBackupSha3_512: protectedBackupDigest } : {}),
    ...(transparent ? { disclosure: 'complete-inner-capsule-public', openingKeyConcentration: 'none-no-recipient-private-key',
      thresholdShareDisclosure: 'one-unsealed-share-per-capsule-threshold-custody-required' } : {}),
    privateMetadata: privateMetadata === undefined ? 'minimal-default' : 'operator-chosen', readback: Object.freeze(readback),
    ...(personalThreshold ? { archiveStateProfileId: personalThreshold.profileId } : {}),
    pinLoss: 'loss-of-all-copies-blocks-anchored-recovery', reader: preservedReader.identity });
}
