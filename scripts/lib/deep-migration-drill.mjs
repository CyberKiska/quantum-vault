import { createHash } from 'node:crypto';
import { canonicalizeJsonToBytes as canonical } from '../../src/core/crypto/manifest/jcs.js';
import { DEEP_ARCHIVE_PROFILE_ID as deep } from '../../src/core/crypto/archive-objects/archive-state.js';
import { prepareDeepArchive, INITIAL_CREATION_MAXIMUM_ENTRY_BYTES as maxEntry } from '../../src/core/crypto/create-archive.js';
import { validateDeepArchiveCustodyPlan } from '../../src/core/crypto/deep-archive-custody.js';
import { checkCancellation as check } from '../../src/core/crypto/common.js';
import { withValidatedRecipientCandidates } from '../../src/core/crypto/qvcs.js';
import { exportRecoveryIntent as exportPin, importRecoveryIntent as importPin } from '../../src/core/crypto/recovery-intent.js';
import { defineStage12QvrpPublicationOperations as publication } from '../../src/core/crypto/transactional-spool.js';
import { selectSelfCheckSubsets as quorums } from '../../src/core/cli/lib/node-kit-transaction.js';
import { recoverKit, KIT_CAPSULE_MAXIMUM_BYTES as maxCapsule } from '../../src/core/cli/lib/node-kit-recovery.js';
import { createNodeRecoveryProvider } from '../../src/core/cli/lib/node-recovery-provider.js';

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

    const provider = await createNodeRecoveryProvider({ profile: 'sealed' });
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
    await withValidatedRecipientCandidates({ candidates, digestProvider: provider.digestProvider,
      operations: provider.carrierOperations, signal, consume: validated => recoverKit({
        candidates: validated, capsules: source, provider, publication: sink, recoveryIntent: predecessorIntent, signal }) });
    checked(complete && metadata, 'predecessor was not authenticated');
    const contentSha3_512 = hash(content);
    const transparent = await createNodeRecoveryProvider({ profile: 'transparent' });
    successor = await prepareDeepArchive({ provider: transparent, profileId: deep,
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
