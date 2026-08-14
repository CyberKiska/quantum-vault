import { sha3_512 } from '@noble/hashes/sha3.js';
import { bytesEqual, toHex } from '../bytes.js';
import {
  canonicalizeArchiveStateDescriptor,
  canonicalizeCohortBinding,
  deriveCohortId,
  parseArchiveStateDescriptorBytes,
  parseCohortBindingBytes,
  parseLifecycleBundleBytes,
} from '../lifecycle/artifacts.js';
import { normalizeHexString } from './lifecycle-cohort-geometry.js';

export function mergeLifecycleShardIntoCohortGroups(byIdentity, shard, options) {
  const { groupLabel, missingIdentityMessage } = options;
  const parsedArchiveState = parseArchiveStateDescriptorBytes(shard?.archiveStateBytes);
  const parsedCohortBinding = parseCohortBindingBytes(shard?.cohortBindingBytes);
  const archiveId = normalizeHexString(parsedArchiveState.archiveState.archiveId);
  const stateId = normalizeHexString(parsedArchiveState.stateId);
  const cohortBindingDigestHex = normalizeHexString(parsedCohortBinding.digest.value);
  const cohortId = normalizeHexString(deriveCohortId({
    archiveId,
    stateId,
    cohortBindingDigest: parsedCohortBinding.digest,
  }));
  if (!archiveId || !stateId || !cohortId) throw new Error(missingIdentityMessage);
  if (normalizeHexString(shard?.archiveStateDigestHex) !== stateId) {
    throw new Error(`archive-state digest mismatch inside ${groupLabel}`);
  }
  if (normalizeHexString(shard?.cohortBindingDigestHex) !== cohortBindingDigestHex) {
    throw new Error(`cohort-binding digest mismatch inside ${groupLabel}`);
  }
  if (normalizeHexString(parsedCohortBinding.cohortBinding.archiveId) !== archiveId) {
    throw new Error(`cohort-binding archiveId mismatch inside ${groupLabel}`);
  }
  if (normalizeHexString(parsedCohortBinding.cohortBinding.stateId) !== stateId) {
    throw new Error(`cohort-binding stateId mismatch inside ${groupLabel}`);
  }
  if (
    normalizeHexString(shard?.metaJSON?.archiveId) !== archiveId ||
    normalizeHexString(shard?.metaJSON?.stateId) !== stateId ||
    normalizeHexString(shard?.metaJSON?.cohortId) !== cohortId
  ) {
    throw new Error(`Shard metadata identity mismatch inside ${groupLabel}`);
  }
  const key = `${archiveId}:${stateId}:${cohortId}`;
  if (!byIdentity.has(key)) {
    byIdentity.set(key, {
      key,
      archiveId,
      stateId,
      cohortId,
      archiveStateBytes: parsedArchiveState.bytes.slice(),
      archiveStateDigestHex: stateId,
      archiveState: parsedArchiveState.archiveState,
      cohortBindingBytes: parsedCohortBinding.bytes.slice(),
      cohortBindingDigestHex,
      cohortBinding: parsedCohortBinding.cohortBinding,
      embeddedLifecycleBundles: new Map(),
      shards: [],
    });
  }
  const entry = byIdentity.get(key);
  if (!bytesEqual(entry.archiveStateBytes, shard.archiveStateBytes)) {
    throw new Error(`Exact archive-state byte mismatch inside ${groupLabel} ${key}`);
  }
  if (!bytesEqual(entry.cohortBindingBytes, shard.cohortBindingBytes)) {
    throw new Error(`Exact cohort-binding byte mismatch inside ${groupLabel} ${key}`);
  }
  if (entry.archiveStateDigestHex !== normalizeHexString(shard.archiveStateDigestHex)) {
    throw new Error(`archive-state digest mismatch inside ${groupLabel} ${key}`);
  }
  if (entry.cohortBindingDigestHex !== normalizeHexString(shard.cohortBindingDigestHex)) {
    throw new Error(`cohort-binding digest mismatch inside ${groupLabel} ${key}`);
  }
  const lifecycleBundleDigestHex = toHex(sha3_512(shard.lifecycleBundleBytes));
  if (lifecycleBundleDigestHex !== normalizeHexString(shard.lifecycleBundleDigestHex)) {
    throw new Error(`Lifecycle-bundle digest mismatch inside ${groupLabel} ${key}`);
  }
  if (!entry.embeddedLifecycleBundles.has(lifecycleBundleDigestHex)) {
    entry.embeddedLifecycleBundles.set(lifecycleBundleDigestHex, {
      digestHex: lifecycleBundleDigestHex,
      bytes: shard.lifecycleBundleBytes.slice(),
    });
  }
  const bundleEntry = entry.embeddedLifecycleBundles.get(lifecycleBundleDigestHex);
  if (!bytesEqual(bundleEntry.bytes, shard.lifecycleBundleBytes)) {
    throw new Error(`Lifecycle-bundle bytes mismatch inside ${groupLabel} ${key} for digest ${lifecycleBundleDigestHex}`);
  }
  entry.shards.push(shard);
}

export async function rehydrateLifecycleBundleForCohort(candidate, bundleEntry, sourceLabel = 'lifecycle bundle') {
  if (!(bundleEntry?.bytes instanceof Uint8Array)) {
    throw new Error(`Missing canonical bytes for ${sourceLabel}`);
  }
  const parsedBundle = await parseLifecycleBundleBytes(bundleEntry.bytes);
  const digestHex = normalizeHexString(parsedBundle.digest.value);
  if (digestHex !== normalizeHexString(bundleEntry.digestHex)) {
    throw new Error(`${sourceLabel} digest does not match its canonical bytes`);
  }

  const canonicalArchiveState = canonicalizeArchiveStateDescriptor(parsedBundle.lifecycleBundle.archiveState);
  const canonicalCohortBinding = canonicalizeCohortBinding(parsedBundle.lifecycleBundle.currentCohortBinding);
  if (
    parsedBundle.lifecycleBundle.archiveStateDigest.value !== candidate.archiveStateDigestHex ||
    !bytesEqual(canonicalArchiveState.bytes, candidate.archiveStateBytes)
  ) {
    throw new Error(`${sourceLabel} does not match the selected archive-state bytes`);
  }
  if (
    parsedBundle.lifecycleBundle.currentCohortBindingDigest.value !== candidate.cohortBindingDigestHex ||
    !bytesEqual(canonicalCohortBinding.bytes, candidate.cohortBindingBytes)
  ) {
    throw new Error(`${sourceLabel} does not match the selected cohort-binding bytes`);
  }

  return {
    lifecycleBundle: parsedBundle.lifecycleBundle,
    lifecycleBundleBytes: parsedBundle.bytes,
    lifecycleBundleDigestHex: digestHex,
  };
}
