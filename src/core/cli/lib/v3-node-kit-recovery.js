import { V3_PERSONAL_MAXIMUM_CAPSULES, V3_STRICT_PERSONAL_PROFILES, V3_PINNED_TRANSPARENT_PROFILES, V3_PERSONAL_MULTI_ENTRY_PROFILE_ID } from '../../crypto/v3/archive-objects/archive-state.js';
import { createHash } from 'node:crypto';
import { withExploratoryV3QvcsRecoveryBatch, withExploratoryV3QvcsSourceRecoveryBatch } from '../../crypto/v3/m2/qvcs.js';
import { defineExploratoryV3QvctRecoveryOperations, withExploratoryV3QvctRecoveryBatch, withExploratoryV3QvctSourceRecoveryBatch } from '../../crypto/v3/m2/qvct.js';
import { aggregateExploratoryV3RecoveryCapsules, reconstructExploratoryV3ArchiveToTransactionalPublication } from '../../crypto/v3/m2/recovery.js';
import { createExploratoryV3RecoveryProviderPlan } from '../../crypto/v3/m2/recovery-provider-preflight.js';
import { defineExploratoryV3TransactionalSpoolOperations,
  defineExploratoryV3Stage12QvrpPublicationOperations } from '../../crypto/v3/m2/transactional-spool.js';
import { checkV3M2Cancellation as check, failV3M2, V3_M2_ERROR_CODES } from '../../crypto/v3/m2/common.js';
import { V3_QVRP_LOCAL_MAXIMUM_BYTES } from '../../crypto/v3/m2/qvrp.js';
import { checkLargeRecoveryAdmission } from '../../crypto/v3/m2/recovery-resource-limits.js';
import { classifyExploratoryV3Artifact } from '../../crypto/v3/artifact-classification.js';

// Encrypted rollback storage for a small reconstruction stays in process memory, with no persistent intermediate
// spool or spool key, within this budget.
export const V3_KIT_MEMORY_SPOOL_MAXIMUM_BYTES = 2 * 1024 * 1024;

// Whether a selection needs the encrypted file spool. A reconstructed representation is at most the k fragments it
// is rebuilt from, each inside one supplied capsule, so the supplied capsules' total length bounds it before any
// secret work. Source-backed selections always spool to a file.
export function v3KitNeedsFileSpool({ capsules, sourceCapsules }) {
  return Boolean(sourceCapsules)
    || capsules.reduce((total, bytes) => total + bytes.byteLength, 0) > V3_KIT_MEMORY_SPOOL_MAXIMUM_BYTES;
}

export function createExploratoryV3KitMemorySpool(provider) {
  const stores = new Set();
  let total = 0;
  return defineExploratoryV3TransactionalSpoolOperations({ ...provider.spoolCryptography,
    createStore: () => { const store = { chunks: [], length: 0 }; stores.add(store); return store; },
    writeStore: ({ bytes, signal, store }) => {
      check(signal);
      if (!stores.has(store) || total + bytes.length > V3_KIT_MEMORY_SPOOL_MAXIMUM_BYTES) return false;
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

// The largest personal cohort has 16 capsules, and one recovery batch takes at most that many inputs, as the
// Rust reader does. A smaller cohort's originals and resealed copies can be presented together within it.
export const V3_KIT_RECOVERY_MAXIMUM_INPUTS = V3_PERSONAL_MAXIMUM_CAPSULES;
// The largest capsule file the lane produces: a sealed carrier in the 1 MiB padding class (1,668-byte header,
// 1,048,576 padded bytes and one 24-byte record frame), which a transparent carrier never reaches.
export const V3_KIT_CAPSULE_MAXIMUM_BYTES = 1_050_268;
// That 1 MiB class is padding class 3, so a creation padding floor above it would produce capsules the kit cannot read.
export const V3_KIT_PADDING_FLOOR_MAXIMUM_CLASS = 3;

export async function withV3KitCapsuleSnapshots(paths, read, consume) {
  const capsules = [], readable = [];
  try {
    for (const path of paths) {
      try { capsules.push(await read(path)); readable.push(true); }
      catch { readable.push(false); }
    }
    return await consume(capsules, readable);
  } finally {
    for (const bytes of capsules) bytes.fill(0);
  }
}

export async function recoverExploratoryV3Kit({ provider, candidates, sourceCapsules, capsules = sourceCapsules, closeInputs, recoveryIntent,
  resourceProfile, admission,
  transactionalSpoolOperations,
  publication, signal, excludeUnopened = false, report = {} }) {
  if (resourceProfile !== undefined || admission !== undefined) {
    if (resourceProfile !== 'large' || !sourceCapsules || !transactionalSpoolOperations) failV3M2(V3_M2_ERROR_CODES.POLICY_INELIGIBLE);
    checkLargeRecoveryAdmission(admission, sourceCapsules);
  }
  transactionalSpoolOperations ??= createExploratoryV3KitMemorySpool(provider);
  // The recovery lane takes one input too: a custodian confirms that their own key opens their own capsule.
  if (!Array.isArray(capsules) || capsules.length < (excludeUnopened ? 1 : 2)
    || capsules.length > V3_KIT_RECOVERY_MAXIMUM_INPUTS
    || (!sourceCapsules && capsules.some((b) => !(b instanceof Uint8Array) || b.length > V3_KIT_CAPSULE_MAXIMUM_BYTES))) {
    throw new Error('initial kit capsule bounds exceeded');
  }
  // A recovery attempt is wholly sealed or wholly transparent; a mixed set is refused, never partly counted.
  const facts = (item) => sourceCapsules ? item.facts : classifyExploratoryV3Artifact({ bytes: item, signal });
  const pinnedProfile = recoveryIntent?.expectedArchiveStateProfileId !== undefined;
  if (V3_PINNED_TRANSPARENT_PROFILES.includes(recoveryIntent?.expectedArchiveStateProfileId)
    && (candidates?.length || capsules.some((item) => facts(item).kind !== 'transparent-capsule'))) {
    failV3M2(V3_M2_ERROR_CODES.POLICY_INELIGIBLE);
  }
  if (recoveryIntent?.expectedArchiveStateProfileId === V3_PERSONAL_MULTI_ENTRY_PROFILE_ID
    && capsules.some((item) => !facts(item).carrier)) failV3M2(V3_M2_ERROR_CODES.POLICY_INELIGIBLE);
  const carrierKinds = new Set(capsules.map((item) => facts(item).carrier).filter(Boolean));
  if (carrierKinds.size > 1) throw new Error('mixed sealed and transparent capsules');
  const transparent = carrierKinds.has('qvct');
  // A transparent carrier needs no key; the same payload, slot and spool operations apply.
  const carrierOperations = transparent ? defineExploratoryV3QvctRecoveryOperations({
    decryptRecord: provider.payloadOperations.decryptRecord, encryptRecord: provider.payloadOperations.encryptRecord,
    kmac256: provider.payloadOperations.kmac256, randomBytes: provider.carrierOperations.randomBytes,
    unwrapDek: provider.slotOperations.unwrapDek }) : provider.carrierOperations;
  const open = (items, consume, recoveryProviderPlan, report) => {
    const args = { authorizeSecretWork: async () => true, consume, digestProvider: provider.digestProvider,
      operations: carrierOperations, recoveryProviderPlan, report, signal, excludeUnopened: excludeUnopened && !pinnedProfile };
    if (sourceCapsules) {
      const sources = items.map((item) => item.source);
      return transparent ? withExploratoryV3QvctSourceRecoveryBatch({ ...args, resourceProfile, sources })
        : withExploratoryV3QvcsSourceRecoveryBatch({ ...args, resourceProfile, candidates, sources,
          maximumAuthenticatedQvfrBytes: admission?.qvpl, spoolOperations: transactionalSpoolOperations });
    }
    return transparent ? withExploratoryV3QvctRecoveryBatch({ ...args, carriers: items })
      : withExploratoryV3QvcsRecoveryBatch({ ...args, candidates, carriers: items });
  };
  // Recovery only; creation keeps the all-or-nothing self-check. An input that is not authenticated material (bad
  // framing, a byte-identical copy, a carrier no supplied key opens, or a second carrier of an inner capsule already
  // opened) contributes nothing and is reported by the caller's own position. A byte-identical carrier is skipped
  // before opening; the rest are opened exactly once, in the core batch, which still fails closed on any
  // inconsistency among authenticated inputs, including two that claim one coordinate.
  let inputs = capsules;
  let positions;
  const statuses = [];
  const batchReport = {};
  if (excludeUnopened) {
    inputs = [];
    positions = [];
    const seen = new Set();
    for (const [position, item] of capsules.entries()) {
      check(signal);
      const { kind, reason } = facts(item);
      let status = kind === (transparent ? 'transparent-capsule' : 'sealed-capsule') ? 'opened' : reason ?? kind;
      const digest = sourceCapsules ? item.sha3_512 : createHash('sha3-512').update(item).digest('hex');
      if (status === 'opened' && seen.has(digest)) {
        if (V3_STRICT_PERSONAL_PROFILES.includes(recoveryIntent.expectedArchiveStateProfileId)) failV3M2(V3_M2_ERROR_CODES.POLICY_INELIGIBLE);
        status = 'duplicate';
      }
      if (status === 'opened') { seen.add(digest); inputs.push(item); positions.push(position); }
      statuses[position] = status;
    }
    report.inputs = statuses;
    if (inputs.length === 0) failV3M2(V3_M2_ERROR_CODES.LOCKED_OR_CORRUPT);
  }
  if (provider.profile !== (transparent ? 'transparent' : 'sealed')) {
    if (excludeUnopened) positions.forEach((position) => { statuses[position] = 'locked-or-corrupt'; });
    failV3M2(V3_M2_ERROR_CODES.LOCKED_OR_CORRUPT);
  }
  const recoveryProviderPlan = createExploratoryV3RecoveryProviderPlan({ carrierKind: transparent ? 'qvct' : 'qvcs',
    carrierOperations, payloadOperations: provider.payloadOperations,
    slotOperations: provider.slotOperations, transactionalSpoolOperations });
  try {
    return await open(inputs, async (verified) => {
      const stage10 = aggregateExploratoryV3RecoveryCapsules({ capsules: verified, recoveryIntent, signal });
      return reconstructExploratoryV3ArchiveToTransactionalPublication({ ...provider, stage10, largeAdmission: admission,
        maximumQvplBytes: admission?.qvpl ?? 17 * 1024 * 1024,
        maximumRepresentationBytes: admission?.qvpl ?? V3_QVRP_LOCAL_MAXIMUM_BYTES,
        maximumRsWorkUnits: admission?.maximumRsWorkUnits,
        authorizeSecretWork: async () => true, authorizePlaintextRelease: async ({ aggregateEntryBytes, entryCount }) => {
          if (admission && (entryCount !== 1 || BigInt(aggregateEntryBytes) > BigInt(admission.entry))) return false;
          const multiple = recoveryIntent.expectedArchiveStateProfileId === V3_PERSONAL_MULTI_ENTRY_PROFILE_ID;
          if (multiple ? entryCount < 2 || entryCount > 128 : entryCount !== 1) return false;
          // All source fragments have been consumed before plaintext publication.
          closeInputs?.();
          return true;
        },
        stage12PublicationOperations: publication, transactionalSpoolOperations, signal });
    }, recoveryProviderPlan, batchReport);
  } finally {
    // The batch reports by position among the inputs it was given; the caller sees every supplied position.
    if (excludeUnopened) positions.forEach((position, index) => { statuses[position] = batchReport.carrierStatuses?.[index] ?? 'not-evaluated'; });
  }
}

// Recovery drill: the core authenticates every lane and digest-checks every
// entry before commit. This sink keeps nothing, so no plaintext is written.
export function createExploratoryV3DiscardPublication(validateDirectory) {
  let complete = false;
  return { get complete() { return complete; },
    operations: defineExploratoryV3Stage12QvrpPublicationOperations({
      begin: ({ entries }) => { validateDirectory?.(entries); return {}; }, beginEntry: () => ({}), writeEntry: () => true, finishEntry: () => true,
      finish: () => true, commit: () => { complete = true; return true; },
      rollback: () => { complete = false; return true; },
    }) };
}

export function createExploratoryV3SelfCheckPublication(expectedBytes, layout) {
  return createExploratoryV3DigestSelfCheckPublication(expectedBytes.length, createHash('sha3-512').update(expectedBytes).digest('hex'), layout);
}

export function createExploratoryV3DigestSelfCheckPublication(expectedLength, expectedDigest, layout) {
  if (!Number.isSafeInteger(expectedLength) || expectedLength < 0 || !/^[0-9a-f]{128}$/.test(expectedDigest)) {
    throw new Error('invalid expected entry digest or length');
  }
  let hash, entryIndex = 0, length = 0, complete = false;
  return { get complete() { return complete; },
    operations: defineExploratoryV3Stage12QvrpPublicationOperations({
      begin: ({ entryCount, aggregateEntryBytes }) => {
        if (entryCount !== (layout?.length ?? 1) || Number(aggregateEntryBytes) !== expectedLength) throw new Error('self-check length mismatch');
        hash = createHash('sha3-512'); return {};
      },
      beginEntry: ({ index, expectedByteLength, logicalName, mediaType }) => {
        const expected = layout?.[index];
        if (index !== entryIndex || (layout && (!expected || expected.logicalName !== logicalName || expected.mediaType !== mediaType
          || expected.length !== Number(expectedByteLength)))) throw new Error('self-check entry mismatch');
        entryIndex++;
        return {};
      },
      writeEntry: ({ bytes }) => { hash.update(bytes); length += bytes.length; return true; },
      finishEntry: () => true, finish: () => true,
      commit: () => { complete = entryIndex === (layout?.length ?? 1) && length === expectedLength && hash.digest('hex') === expectedDigest; return complete; },
      rollback: () => { complete = false; return true; },
    }) };
}
