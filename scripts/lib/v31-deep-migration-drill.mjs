import { createHash } from 'node:crypto';
import { canonicalizeJsonToBytes as canonical } from '../../src/core/crypto/manifest/jcs.js';
import { V3_DEEP_ARCHIVE_PROFILE_ID as deep } from '../../src/core/crypto/v3/archive-objects/archive-state.js';
import { prepareExploratoryV3DeepArchive, V3_INITIAL_CREATION_MAXIMUM_ENTRY_BYTES as maxEntry } from '../../src/core/crypto/v3/create-archive.js';
import { validateDeepArchiveCustodyPlan } from '../../src/core/crypto/v3/deep-archive-custody.js';
import { checkV3M2Cancellation as check } from '../../src/core/crypto/v3/m2/common.js';
import { withExploratoryV3ValidatedRecipientCandidates } from '../../src/core/crypto/v3/m2/qvcs.js';
import { exportExploratoryV3RecoveryIntent as exportPin, importExploratoryV3RecoveryIntent as importPin } from '../../src/core/crypto/v3/m2/recovery-intent.js';
import { defineExploratoryV3Stage12QvrpPublicationOperations as publication } from '../../src/core/crypto/v3/m2/transactional-spool.js';
import { selectExploratoryV3SelfCheckSubsets as quorums } from '../../src/core/cli/lib/v3-node-kit-transaction.js';
import { recoverExploratoryV3Kit, V3_KIT_CAPSULE_MAXIMUM_BYTES as maxCapsule } from '../../src/core/cli/lib/v3-node-kit-recovery.js';
import { createExploratoryV3NodeRecoveryProvider } from '../../src/core/cli/lib/v3-node-recovery-provider.js';

const hash = bytes => createHash('sha3-512').update(bytes).digest('hex');
const canonicalHash = value => hash(canonical(value));
const checked = (ok, reason) => { if (!ok) throw new Error(reason); };

// Only the bounded sealed predecessor and a single Deep successor are admitted.
// verifySubset cold-restores the exact bytes received and returns the recovered
// entry digest, or null for a completed cryptographic refusal. I/O errors throw.
export async function drillSealedToDeepMigration({ capsules, candidates, predecessorPin, custodyPlan,
  salvageAuthorizationSha3_512, verifySubset, authorizeContinuity, signal }) {
  check(signal);
  checked(Array.isArray(capsules) && capsules.length >= 2 && capsules.length <= 3
    && capsules.every(bytes => bytes instanceof Uint8Array && bytes.byteLength <= maxCapsule),
  'unsupported migration predecessor');
  checked(typeof verifySubset === 'function' && typeof authorizeContinuity === 'function', 'missing local authority');
  const predecessorIntent = importPin(predecessorPin, { signal });
  const predecessorPinSha3_512 = hash(exportPin(predecessorIntent));
  const geometry = validateDeepArchiveCustodyPlan(custodyPlan);
  const plan = structuredClone(custodyPlan);
  const custodyPlanSha3_512 = canonicalHash(plan);
  const source = [];
  let content, metadata, written = 0, complete = false, successor;
  try {
    for (const bytes of capsules) source.push(Uint8Array.from(bytes));
    const predecessorCapsulesSha3_512 = source.map(hash);
    const request = { action: 'salvage-to-deep-authentication-drill/v1', custodyPlanSha3_512,
      predecessorCapsulesSha3_512, predecessorPinSha3_512, successorProfile: deep };
    checked(canonicalHash(request) === salvageAuthorizationSha3_512, 'local salvage authorization mismatch');

    const provider = await createExploratoryV3NodeRecoveryProvider({ profile: 'sealed' });
    const sink = publication({
      begin: ({ entryCount, aggregateEntryBytes }) => {
        checked(entryCount === 1 && aggregateEntryBytes <= BigInt(maxEntry), 'unsupported migration source size');
        content = new Uint8Array(Number(aggregateEntryBytes)); return {};
      },
      beginEntry: ({ index, logicalName, mediaType, expectedByteLength }) => {
        checked(index === 0 && expectedByteLength === BigInt(content.length), 'unsupported migration entry');
        metadata = { logicalName, mediaType }; return {};
      },
      writeEntry: ({ bytes, offset }) => {
        checked(offset === BigInt(written) && bytes.length <= content.length - written, 'migration entry boundary');
        content.set(bytes, written); written += bytes.length; return true;
      },
      finishEntry: () => written === content.length, finish: () => true,
      commit: () => { complete = true; return true; },
      rollback: () => { content?.fill(0); complete = false; return true; },
    });
    await withExploratoryV3ValidatedRecipientCandidates({ candidates, digestProvider: provider.digestProvider,
      operations: provider.carrierOperations, signal, consume: validated => recoverExploratoryV3Kit({
        candidates: validated, capsules: source, provider, publication: sink, recoveryIntent: predecessorIntent, signal }) });
    checked(complete && metadata, 'predecessor was not authenticated');
    const contentSha3_512 = hash(content);
    const transparent = await createExploratoryV3NodeRecoveryProvider({ profile: 'transparent' });
    successor = await prepareExploratoryV3DeepArchive({ provider: transparent, profileId: deep,
      sourceBytes: content, privateMetadata: metadata, custodyPlan: plan, signal });
    content.fill(0);
    const pin = exportPin(successor.recoveryIntent);
    const successorPinSha3_512 = hash(pin);
    const successorCapsulesSha3_512 = successor.capsules.map(hash);
    checked(successor.recoveryIntent.expectedCohortRef.digestValue !== predecessorIntent.expectedCohortRef.digestValue,
      'successor reused the predecessor');
    const { subsets } = quorums(geometry.capsules, geometry.threshold);
    for (const reader of ['js', 'rust']) {
      const verify = async (subset, expected, intent) => {
        check(signal);
        const files = [];
        try {
          for (const i of subset) files.push(Uint8Array.from(successor.capsules[i]));
          const result = await verifySubset({ reader, capsules: files, pin: Uint8Array.from(intent), signal });
          check(signal);
          checked(result === expected, 'independent verification mismatch');
        } finally { for (const bytes of files) bytes.fill(0); }
      };
      for (const subset of subsets) await verify(subset, contentSha3_512, pin);
      await verify(subsets[0].slice(1), null, pin);
      await verify(subsets[0], null, exportPin(predecessorIntent));
    }
    checked(successor.capsules.every((b, i) => hash(b) === successorCapsulesSha3_512[i])
      && source.every((b, i) => hash(b) === predecessorCapsulesSha3_512[i]), 'staged generation changed');
    const record = { action: 'verify-deep-continuity-drill/v1', contentSha3_512, custodyPlanSha3_512,
      predecessorCapsulesSha3_512, predecessorPinSha3_512, provenance: 'historical-authorship-unresolved',
      successorCapsulesSha3_512, successorPinSha3_512, successorProfile: deep };
    const expected = canonicalHash(record);
    const externalPin = await authorizeContinuity(canonical(record), signal);
    check(signal);
    checked(expected === externalPin, 'independent continuity pin mismatch');
    return Object.freeze({ continuitySha3_512: expected, verifiedSubsetsPerReader: subsets.length,
      historicalAuthorship: 'unresolved', productionActivated: false });
  } finally {
    content?.fill(0);
    for (const bytes of source) bytes.fill(0);
    for (const bytes of successor?.capsules ?? []) bytes.fill(0);
  }
}
