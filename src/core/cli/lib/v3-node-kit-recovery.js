import { createHash } from 'node:crypto';
import { withExploratoryV3QvcsRecoveryBatch } from '../../crypto/v3/m2/qvcs.js';
import { defineExploratoryV3QvctRecoveryOperations, withExploratoryV3QvctRecoveryBatch } from '../../crypto/v3/m2/qvct.js';
import { aggregateExploratoryV3RecoveryCapsules, reconstructExploratoryV3ArchiveToTransactionalPublication } from '../../crypto/v3/m2/recovery.js';
import { createExploratoryV3RecoveryProviderPlan } from '../../crypto/v3/m2/recovery-provider-preflight.js';
import { defineExploratoryV3TransactionalSpoolOperations,
  defineExploratoryV3Stage12QvrpPublicationOperations } from '../../crypto/v3/m2/transactional-spool.js';
import { checkV3M2Cancellation as check, failV3M2, V3_M2_ERROR_CODES } from '../../crypto/v3/m2/common.js';
import { classifyExploratoryV3Artifact } from '../../crypto/v3/artifact-classification.js';

// The initial CLI has a small explicit cap, so encrypted rollback storage stays
// in process memory; there is no persistent intermediate spool or spool key.
export function createExploratoryV3KitMemorySpool(provider) {
  const stores = new Set();
  let total = 0;
  return defineExploratoryV3TransactionalSpoolOperations({ ...provider.spoolCryptography,
    createStore: () => { const store = { chunks: [], length: 0 }; stores.add(store); return store; },
    writeStore: ({ bytes, signal, store }) => {
      check(signal);
      if (!stores.has(store) || total + bytes.length > 2 * 1024 * 1024) return false;
      store.chunks.push(Uint8Array.from(bytes)); store.length += bytes.length; total += bytes.length; return true;
    },
    finishStore: ({ expectedByteLength, store }) => stores.has(store) && store.length === Number(expectedByteLength),
    readStore: ({ length, offset, signal, store }) => {
      check(signal);
      if (!stores.has(store) || length > 1024 * 1024) throw new Error('invalid bounded spool read');
      const start = Number(offset), out = new Uint8Array(Math.max(0, Math.min(length, store.length - start)));
      let cursor = 0;
      for (const chunk of store.chunks) {
        const from = Math.max(0, start - cursor), to = Math.min(chunk.length, start + out.length - cursor);
        if (to > from) out.set(chunk.subarray(from, to), cursor + from - start);
        cursor += chunk.length;
      }
      return out;
    },
    removeStore: ({ store }) => {
      if (!stores.delete(store)) return false;
      for (const chunk of store.chunks) chunk.fill(0);
      total -= store.length; store.chunks.length = 0; store.length = 0; return true;
    },
    quarantineStore: () => false,
  });
}

// The lane's cohort has three capsules (create-archive.js). Recovery accepts twice that, so original and
// resealed copies can be presented together; creation checks exactly the delivered three.
const KIT_COHORT_CAPSULES = 3;
export const V3_KIT_RECOVERY_MAXIMUM_INPUTS = 2 * KIT_COHORT_CAPSULES;

// Counting identity of an opened carrier: the authenticated inner capsule, never the carrier bytes. Cohort, index
// and the share and fragment commitments are all bound to the pinned cohort's Merkle leaf by the opening.
const innerCapsuleIdentity = ({ capsule }) => [capsule.descriptor.cohortRef.digestValue, capsule.descriptor.capsuleIndex,
  capsule.share.shareCommitment.digestValue, capsule.fragment.fragmentReference.digestValue].join(':');

export async function recoverExploratoryV3Kit({ provider, candidates, capsules, recoveryIntent,
  publication, signal, excludeUnopened = false, report = {} }) {
  // The recovery lane takes one input too: a custodian confirms that their own key opens their own capsule.
  if (!Array.isArray(capsules) || capsules.length < (excludeUnopened ? 1 : 2)
    || capsules.length > (excludeUnopened ? V3_KIT_RECOVERY_MAXIMUM_INPUTS : KIT_COHORT_CAPSULES)
    || capsules.some((b) => !(b instanceof Uint8Array) || b.length > 262_500)) {
    throw new Error('initial kit capsule bounds exceeded');
  }
  // A recovery attempt is wholly sealed or wholly transparent; a mixed set is refused, never partly counted.
  const carrierKinds = new Set(capsules.map((bytes) => classifyExploratoryV3Artifact({ bytes, signal }).carrier).filter(Boolean));
  if (carrierKinds.size > 1) throw new Error('mixed sealed and transparent capsules');
  const transparent = carrierKinds.has('qvct');
  // A transparent carrier needs no key; the same payload, slot and spool operations apply.
  const carrierOperations = transparent ? defineExploratoryV3QvctRecoveryOperations({
    decryptRecord: provider.payloadOperations.decryptRecord, encryptRecord: provider.payloadOperations.encryptRecord,
    kmac256: provider.payloadOperations.kmac256, randomBytes: provider.carrierOperations.randomBytes,
    unwrapDek: provider.slotOperations.unwrapDek }) : provider.carrierOperations;
  const open = (carriers, consume, recoveryProviderPlan) => (transparent
    ? withExploratoryV3QvctRecoveryBatch({ authorizeSecretWork: async () => true, carriers,
      digestProvider: provider.digestProvider, operations: carrierOperations, recoveryProviderPlan, signal, consume })
    : withExploratoryV3QvcsRecoveryBatch({ authorizeSecretWork: async () => true, candidates, carriers,
      digestProvider: provider.digestProvider, operations: carrierOperations, recoveryProviderPlan, signal, consume }));
  let usable = capsules;
  if (excludeUnopened) {
    // Recovery only; creation keeps the all-or-nothing self-check. An input that
    // is not authenticated material (bad framing, a byte-identical copy, or a
    // carrier no supplied key opens) contributes nothing and is reported by the
    // caller's own position. A byte-identical carrier is skipped before opening;
    // otherwise a carrier whose authenticated inner capsule equals an earlier one
    // is a duplicate, however it was sealed. Different inner capsules are never
    // merged or dropped: the strict batch below still fails closed on any
    // inconsistency among them, including two that claim one coordinate.
    // ponytail: each input is opened once alone and once in the batch; fold the
    // probe into the core batch if this lane grows beyond three capsules.
    usable = [];
    report.inputs = [];
    const seen = new Set(), seenInner = new Set();
    for (const bytes of capsules) {
      check(signal);
      const { kind, reason } = classifyExploratoryV3Artifact({ bytes, signal });
      const digest = createHash('sha3-512').update(bytes).digest('hex');
      let status = kind === (transparent ? 'transparent-capsule' : 'sealed-capsule') ? 'opened' : reason ?? kind;
      if (status === 'opened' && seen.has(digest)) status = 'duplicate';
      let identity;
      if (status === 'opened') {
        try { identity = await open([bytes], async ([verified]) => innerCapsuleIdentity(verified)); } catch (error) {
          if (signal?.aborted) throw error;
          // A sealed carrier that does not open is one coarse class; a transparent one names its public failure.
          if (transparent ? !error?.code : error?.code !== V3_M2_ERROR_CODES.LOCKED_OR_CORRUPT) throw error;
          status = transparent ? error.code : 'locked-or-corrupt';
        }
      }
      if (status === 'opened' && seenInner.has(identity)) status = 'duplicate';
      if (status === 'opened') { seen.add(digest); seenInner.add(identity); usable.push(bytes); }
      report.inputs.push(status);
    }
    if (usable.length === 0) failV3M2(V3_M2_ERROR_CODES.LOCKED_OR_CORRUPT);
  }
  const transactionalSpoolOperations = createExploratoryV3KitMemorySpool(provider);
  const recoveryProviderPlan = createExploratoryV3RecoveryProviderPlan({ carrierKind: transparent ? 'qvct' : 'qvcs',
    carrierOperations, payloadOperations: provider.payloadOperations,
    slotOperations: provider.slotOperations, transactionalSpoolOperations });
  return open(usable, async (verified) => {
    const stage10 = aggregateExploratoryV3RecoveryCapsules({ capsules: verified, recoveryIntent, signal });
    return reconstructExploratoryV3ArchiveToTransactionalPublication({ ...provider, stage10,
      authorizeSecretWork: async () => true, authorizePlaintextRelease: async () => true,
      stage12PublicationOperations: publication, transactionalSpoolOperations, signal });
  }, recoveryProviderPlan);
}

// Recovery drill: the core authenticates every lane and digest-checks every
// entry before commit. This sink keeps nothing, so no plaintext is written.
export function createExploratoryV3DiscardPublication() {
  let complete = false;
  return { get complete() { return complete; },
    operations: defineExploratoryV3Stage12QvrpPublicationOperations({
      begin: () => ({}), beginEntry: () => ({}), writeEntry: () => true, finishEntry: () => true,
      finish: () => true, commit: () => { complete = true; return true; },
      rollback: () => { complete = false; return true; },
    }) };
}

export function createExploratoryV3SelfCheckPublication(expectedBytes) {
  const expectedDigest = createHash('sha3-512').update(expectedBytes).digest('hex');
  let hash, length = 0, complete = false;
  return { get complete() { return complete; },
    operations: defineExploratoryV3Stage12QvrpPublicationOperations({
      begin: ({ entryCount, aggregateEntryBytes }) => {
        if (entryCount !== 1 || Number(aggregateEntryBytes) !== expectedBytes.length) throw new Error('self-check length mismatch');
        hash = createHash('sha3-512'); return {};
      },
      beginEntry: () => ({}),
      writeEntry: ({ bytes }) => { hash.update(bytes); length += bytes.length; return true; },
      finishEntry: () => true, finish: () => true,
      commit: () => { complete = length === expectedBytes.length && hash.digest('hex') === expectedDigest; return complete; },
      rollback: () => { complete = false; return true; },
    }) };
}
