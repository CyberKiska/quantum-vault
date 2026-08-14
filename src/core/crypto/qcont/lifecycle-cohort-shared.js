// Compatibility facade for callers that predate the cohort module split.
export {
  MAX_RECONSTRUCTED_CIPHERTEXT_BYTES,
  normalizeHexString,
} from './lifecycle-cohort-geometry.js';
export {
  mergeLifecycleShardIntoCohortGroups,
  rehydrateLifecycleBundleForCohort,
} from './lifecycle-cohort-context.js';
export {
  assertArchiveStateMatchesQencMetadata,
  reconstructLifecycleCohortMaterial,
} from './lifecycle-cohort-reconstruction.js';
