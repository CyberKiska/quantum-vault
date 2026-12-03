// --- Shared Crypto Constants ---

// V3 candidate digest/profile constants. These describe exploratory-disabled
// semantics only.
export const V3_FORMAT_GENERATION = 'qv-v3';
export const V3_HASH_FRAME_PROFILE_ID = 'qv-hash-frame-v1';
export const V3_CORE_DIGEST_ALGORITHM_ID = 'QV-DIGEST-SHA3-512-v1';
export const V3_CORE_DIGEST_BYTES = 64;
export const V3_HASH_FRAME_MAXIMUM_FIELDS = 64;
export const V3_HASH_FRAME_CONTROL_MAXIMUM_BYTES = 1024 * 1024;
export const V3_CRITICAL_ASCII_ID_MAXIMUM_BYTES = 128;
export const V3_PAYLOAD_MAXIMUM_BYTES = 16 * 1024 * 1024 * 1024;
