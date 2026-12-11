import { failV3M2, V3_M2_ERROR_CODES, V3_M2_IN_MEMORY_RECOVERY_BATCH_MAXIMUM_BYTES } from './common.js';

const ordinary = Object.freeze({ carrier: 17 * 1024 * 1024, batch: V3_M2_IN_MEMORY_RECOVERY_BATCH_MAXIMUM_BYTES });
const largeCarrierBytes = 1_073_768_068;
const large = Object.freeze({ carrier: largeCarrierBytes, batch: 16 * largeCarrierBytes });
const admissions = new WeakMap();

export function checkLargeRecoveryAdmission(admission, sourceCapsules) {
  const lengths = admissions.get(admission);
  if (!lengths || (sourceCapsules !== undefined && (!Array.isArray(sourceCapsules)
    || sourceCapsules.length !== lengths.length
    || sourceCapsules.some((item, index) => item?.source?.byteLength !== BigInt(lengths[index]))))) {
    failV3M2(V3_M2_ERROR_CODES.RESOURCE_LIMIT);
  }
}

export function sourceRecoveryLimits(resourceProfile) {
  if (resourceProfile === undefined) return ordinary;
  if (resourceProfile === 'large') return large;
  failV3M2(V3_M2_ERROR_CODES.POLICY_INELIGIBLE);
}

export function admitLargeRecovery(lengths) {
  if (!Array.isArray(lengths) || !lengths.length || lengths.length > 16) failV3M2(V3_M2_ERROR_CODES.RESOURCE_LIMIT);
  let batch = 0;
  for (const bytes of lengths) {
    if (!Number.isSafeInteger(bytes) || bytes < 1 || bytes > large.carrier) failV3M2(V3_M2_ERROR_CODES.RESOURCE_LIMIT);
    batch += bytes;
  }
  const count = lengths.length;
  const qvpl = Math.min(batch, 1_100_000_000);
  const entry = Math.min(qvpl, 1_000_000_000);
  // Each 1 MiB spool record adds 24 bytes. Round the fragment allowance
  // separately per input and allow QVPL and QVRP to coexist with fragments.
  const encryptedBytes = bytes => bytes + 24 * Math.ceil(bytes / 1_048_576);
  const fragments = lengths.reduce((sum, length) => sum + encryptedBytes(length), 0);
  // For each possible k <= count, the rounded input stripe adds less than
  // k*4096 bytes. Charge the exact matrix and all supplied columns again in RS.
  const maxK = Math.min(15, count);
  const maximumRsWorkUnits = BigInt((qvpl + maxK * 4096 - 1) * count + 2 * maxK ** 3);
  const admission = Object.freeze({ qvpl, entry, maximumRsWorkUnits, maximumStores: count + 2,
    spoolBytes: fragments + 2 * encryptedBytes(qvpl), spoolFileBytes: encryptedBytes(Math.max(qvpl, ...lengths)) });
  admissions.set(admission, Object.freeze([...lengths]));
  return admission;
}
